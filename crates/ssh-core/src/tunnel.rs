//! Multiplexed SSH2 port-forwarding **Tunnel** engine (`-L`, `-R`, `-D`) reusing `SessionPool`
//! **Transport Sessions** (`docs/architecture.md` §4.1, §6).
//!
//! Features:
//! - `-L` (Local): local `TcpListener` -> `PooledTransportHandle::open_direct_tcpip`
//! - `-R` (Remote): remote `tcpip-forward` -> server-initiated `forwarded-tcpip` -> local `TcpStream`
//! - `-D` (Dynamic SOCKS5): local RFC 1928 SOCKS5 listener (no-auth + `CONNECT` IPv4/IPv6/domain)
//!   -> `PooledTransportHandle::open_direct_tcpip`
//! - Exact atomic bidirectional `bytes_tx` / `bytes_rx` / `active_connections` tracking
//! - Deterministic immediate port release on stop (`TcpListener` drop + `cancel_tcpip_forward`)
//!   and abort-on-drop cleanup so sibling **Channels** on the shared **Transport Session** are
//!   never affected by per-tunnel errors or stops.
//! - Reconnect readiness (`enabled_tunnels_for_host` / `rebind_transport`) for downstream `#16`.

use std::collections::HashMap;
use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use app_kernel::{
    HostId, TunnelEvent, TunnelId, TunnelKind, TunnelSpec, TunnelStatus, TunnelTrafficSnapshot,
};
use parking_lot::Mutex;
use russh::Channel;
use russh::client;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch};
use tokio::task::{JoinHandle, JoinSet};

use crate::error::SshError;
use crate::pool::PooledTransportHandle;
use crate::session::ForwardedTcpipChannel;

/// Bounded capacity of the `TunnelEvent` channel toward UI Phase 1 (`Ingest`).
pub const TUNNEL_EVENT_CHANNEL_CAPACITY: usize = 256;

const STREAM_COPY_BUF_BYTES: usize = 16 * 1024;
const TRAFFIC_EMIT_INTERVAL: Duration = Duration::from_millis(75);
const SOCKS5_VERSION: u8 = 0x05;
const SOCKS5_AUTH_NONE: u8 = 0x00;
const SOCKS5_AUTH_NO_ACCEPTABLE: u8 = 0xFF;
const SOCKS5_CMD_CONNECT: u8 = 0x01;
const SOCKS5_ATYP_IPV4: u8 = 0x01;
const SOCKS5_ATYP_DOMAIN: u8 = 0x03;
const SOCKS5_ATYP_IPV6: u8 = 0x04;

#[derive(Default)]
struct SharedTraffic {
    bytes_tx: AtomicU64,
    bytes_rx: AtomicU64,
    active_connections: AtomicU32,
}

impl SharedTraffic {
    fn snapshot(&self) -> TunnelTrafficSnapshot {
        TunnelTrafficSnapshot {
            bytes_tx: self.bytes_tx.load(Ordering::Relaxed),
            bytes_rx: self.bytes_rx.load(Ordering::Relaxed),
            active_connections: self.active_connections.load(Ordering::Relaxed),
        }
    }
}

struct RemoteCancelInfo {
    transport: PooledTransportHandle,
    bind_addr: String,
    bind_port: u16,
}

struct ActiveTunnelRuntime {
    host_id: HostId,
    effective_bind_port: u16,
    shutdown_tx: watch::Sender<bool>,
    accept_task: Option<JoinHandle<()>>,
    remote_cancel: Option<RemoteCancelInfo>,
}

impl Drop for ActiveTunnelRuntime {
    fn drop(&mut self) {
        let _ = self.shutdown_tx.send(true);
        if let Some(task) = self.accept_task.take() {
            task.abort();
        }
        if let Some(remote) = self.remote_cancel.take() {
            remote
                .transport
                .unregister_tcpip_forward(&remote.bind_addr, remote.bind_port);
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = remote
                        .transport
                        .cancel_tcpip_forward(&remote.bind_addr, remote.bind_port)
                        .await;
                });
            }
        }
    }
}

/// Abort-on-drop guard protecting `-R` startup while awaiting `request_tcpip_forward` and before
/// `ActiveTunnelRuntime` takes ownership of the registered remote route.
struct RemoteStartGuard {
    remote: Option<RemoteCancelInfo>,
}

impl RemoteStartGuard {
    fn new(remote: Option<RemoteCancelInfo>) -> Self {
        Self { remote }
    }

    fn arm(&mut self, remote: RemoteCancelInfo) {
        self.remote = Some(remote);
    }

    fn disarm(&mut self) -> Option<RemoteCancelInfo> {
        self.remote.take()
    }
}

impl Drop for RemoteStartGuard {
    fn drop(&mut self) {
        if let Some(remote) = self.remote.take() {
            remote
                .transport
                .unregister_tcpip_forward(&remote.bind_addr, remote.bind_port);
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                rt.spawn(async move {
                    let _ = remote
                        .transport
                        .cancel_tcpip_forward(&remote.bind_addr, remote.bind_port)
                        .await;
                });
            }
        }
    }
}

struct TunnelStateEntry {
    spec: TunnelSpec,
    status: TunnelStatus,
    effective_bind_port: Option<u16>,
    traffic: Arc<SharedTraffic>,
    runtime: Option<ActiveTunnelRuntime>,
}

struct TunnelManagerInner {
    entries: Mutex<HashMap<TunnelId, TunnelStateEntry>>,
    /// Tracks operator-enabled **Tunnel** specs so `#16` reconnect recovery can rebuild them
    /// automatically when a **Transport Session** is re-established.
    enabled_specs: Mutex<HashMap<TunnelId, TunnelSpec>>,
    tx_events: mpsc::Sender<TunnelEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

/// Manages multiplexed `-L`, `-R`, and `-D` **Tunnels** across pooled SSH **Transport Sessions**.
#[derive(Clone)]
pub struct TunnelManager {
    inner: Arc<TunnelManagerInner>,
}

impl fmt::Debug for TunnelManager {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let active_count = self
            .inner
            .entries
            .lock()
            .values()
            .filter(|e| e.status.is_active())
            .count();
        f.debug_struct("TunnelManager")
            .field("active_tunnels", &active_count)
            .finish()
    }
}

impl TunnelManager {
    /// Creates a new `TunnelManager` paired with a bounded `TunnelEvent` receiver for UI `Ingest`.
    pub fn new<W>(wake: W) -> (Self, mpsc::Receiver<TunnelEvent>)
    where
        W: Fn() + Send + Sync + 'static,
    {
        let (tx_events, rx_events) = mpsc::channel(TUNNEL_EVENT_CHANNEL_CAPACITY);
        let mgr = Self {
            inner: Arc::new(TunnelManagerInner {
                entries: Mutex::new(HashMap::new()),
                enabled_specs: Mutex::new(HashMap::new()),
                tx_events,
                wake: Arc::new(wake),
            }),
        };
        (mgr, rx_events)
    }

    /// Starts (or restarts) a `-L`, `-R`, or `-D` **Tunnel** reusing `transport`.
    ///
    /// Returns the effective bound port (matching `spec.bind_port` or the OS/server-allocated
    /// ephemeral port when `spec.bind_port == 0`). On failure (e.g., local port already in use),
    /// transitions only this tunnel to [`TunnelStatus::Error`] and emits a `TunnelEvent` without
    /// disrupting `transport` or any sibling **Channels**.
    pub async fn start_tunnel(
        &self,
        spec: TunnelSpec,
        transport: PooledTransportHandle,
    ) -> Result<u16, SshError> {
        self.start_tunnel_inner(spec, transport, true).await
    }

    async fn start_tunnel_inner(
        &self,
        spec: TunnelSpec,
        transport: PooledTransportHandle,
        record_enabled: bool,
    ) -> Result<u16, SshError> {
        let tunnel_id = spec.id;
        let host_id = spec.host_id;

        if let Err(msg) = spec.validate() {
            self.record_error(spec, msg.clone()).await;
            return Err(SshError::Tunnel(msg));
        }

        // Stop any existing runtime for this tunnel ID before starting fresh so port rebinding works.
        self.stop_runtime_only(tunnel_id).await;

        if record_enabled {
            self.inner
                .enabled_specs
                .lock()
                .insert(tunnel_id, spec.clone());
        }

        let traffic = Arc::new(SharedTraffic::default());
        {
            let mut entries = self.inner.entries.lock();
            entries.insert(
                tunnel_id,
                TunnelStateEntry {
                    spec: spec.clone(),
                    status: TunnelStatus::Starting,
                    effective_bind_port: None,
                    traffic: Arc::clone(&traffic),
                    runtime: None,
                },
            );
        }
        // Drop guard: if this start future is aborted (e.g., Vault lock or rapid stop/rebind)
        // while awaiting listener/forward setup, immediately revert `Starting` -> `Stopped` so
        // the tunnel can never get stranded in a zombie `Starting` state.
        struct StartingResetGuard<'a> {
            manager: &'a TunnelManager,
            tunnel_id: TunnelId,
            armed: bool,
        }
        impl Drop for StartingResetGuard<'_> {
            fn drop(&mut self) {
                if self.armed {
                    self.manager
                        .reset_starting_to_stopped_nonblocking(self.tunnel_id);
                }
            }
        }
        let mut starting_guard = StartingResetGuard {
            manager: self,
            tunnel_id,
            armed: true,
        };
        self.emit_status(tunnel_id, host_id, TunnelStatus::Starting, None)
            .await;

        let start_res = match spec.kind {
            TunnelKind::Local => {
                self.start_local(&spec, transport, Arc::clone(&traffic))
                    .await
            }
            TunnelKind::Remote => {
                self.start_remote(&spec, transport, Arc::clone(&traffic))
                    .await
            }
            TunnelKind::Dynamic => {
                self.start_dynamic(&spec, transport, Arc::clone(&traffic))
                    .await
            }
        };

        starting_guard.armed = false;
        match start_res {
            Ok(runtime) => {
                let bound_port = runtime.effective_bind_port;
                {
                    let mut entries = self.inner.entries.lock();
                    if let Some(entry) = entries.get_mut(&tunnel_id) {
                        entry.status = TunnelStatus::Active;
                        entry.effective_bind_port = Some(bound_port);
                        entry.runtime = Some(runtime);
                    }
                }
                self.emit_status(tunnel_id, host_id, TunnelStatus::Active, Some(bound_port))
                    .await;
                Ok(bound_port)
            }
            Err(err) => {
                let msg = err.user_message();
                self.record_error(spec, msg).await;
                Err(err)
            }
        }
    }

    async fn start_local(
        &self,
        spec: &TunnelSpec,
        transport: PooledTransportHandle,
        traffic: Arc<SharedTraffic>,
    ) -> Result<ActiveTunnelRuntime, SshError> {
        let target_host = spec
            .target_host
            .clone()
            .ok_or_else(|| SshError::Tunnel("missing target_host for -L tunnel".to_owned()))?;
        let target_port = spec
            .target_port
            .ok_or_else(|| SshError::Tunnel("missing target_port for -L tunnel".to_owned()))?;

        let listener = TcpListener::bind((spec.bind_addr.as_str(), spec.bind_port))
            .await
            .map_err(|err| {
                SshError::Tunnel(format!(
                    "failed to bind local listener {}:{}: {err}",
                    spec.bind_addr, spec.bind_port
                ))
            })?;
        let effective_port = listener.local_addr().map(|a| a.port()).map_err(|err| {
            SshError::Tunnel(format!("failed to inspect bound local port: {err}"))
        })?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let tunnel_id = spec.id;
        let host_id = spec.host_id;
        let tx_events = self.inner.tx_events.clone();
        let wake = Arc::clone(&self.inner.wake);
        let traffic_for_loop = Arc::clone(&traffic);

        let accept_task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => break,
                    Some(_) = conns.join_next(), if !conns.is_empty() => {}
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((local_stream, peer_addr)) => {
                                let transport = transport.clone();
                                let target_host = target_host.clone();
                                let traffic = Arc::clone(&traffic_for_loop);
                                let tx_events = tx_events.clone();
                                let wake = Arc::clone(&wake);
                                conns.spawn(async move {
                                    let originator_ip = peer_addr.ip().to_string();
                                    let originator_port = peer_addr.port();
                                    let Ok(channel) = transport
                                        .open_direct_tcpip(
                                            &target_host,
                                            target_port,
                                            &originator_ip,
                                            originator_port,
                                        )
                                        .await
                                    else {
                                        return;
                                    };
                                    pump_bidirectional(
                                        local_stream,
                                        channel,
                                        traffic,
                                        tx_events,
                                        wake,
                                        tunnel_id,
                                        host_id,
                                    )
                                    .await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            drop(listener);
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        Ok(ActiveTunnelRuntime {
            host_id,
            effective_bind_port: effective_port,
            shutdown_tx,
            accept_task: Some(accept_task),
            remote_cancel: None,
        })
    }

    async fn start_remote(
        &self,
        spec: &TunnelSpec,
        transport: PooledTransportHandle,
        traffic: Arc<SharedTraffic>,
    ) -> Result<ActiveTunnelRuntime, SshError> {
        let target_host = spec
            .target_host
            .clone()
            .ok_or_else(|| SshError::Tunnel("missing target_host for -R tunnel".to_owned()))?;
        let target_port = spec
            .target_port
            .ok_or_else(|| SshError::Tunnel("missing target_port for -R tunnel".to_owned()))?;

        let mut start_guard =
            RemoteStartGuard::new((spec.bind_port != 0).then(|| RemoteCancelInfo {
                transport: transport.clone(),
                bind_addr: spec.bind_addr.clone(),
                bind_port: spec.bind_port,
            }));

        let (effective_port, mut rx_forwarded) = match transport
            .request_tcpip_forward(&spec.bind_addr, spec.bind_port)
            .await
        {
            Ok(pair) => {
                start_guard.arm(RemoteCancelInfo {
                    transport: transport.clone(),
                    bind_addr: spec.bind_addr.clone(),
                    bind_port: pair.0,
                });
                pair
            }
            Err(err) => {
                let _ = start_guard.disarm();
                return Err(SshError::Tunnel(format!(
                    "remote tcpip-forward {}:{} failed: {err}",
                    spec.bind_addr, spec.bind_port
                )));
            }
        };

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let tunnel_id = spec.id;
        let host_id = spec.host_id;
        let tx_events = self.inner.tx_events.clone();
        let wake = Arc::clone(&self.inner.wake);
        let traffic_for_loop = Arc::clone(&traffic);

        let accept_task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => break,
                    Some(_) = conns.join_next(), if !conns.is_empty() => {}
                    incoming = rx_forwarded.recv() => {
                        let Some(ForwardedTcpipChannel { channel, .. }) = incoming else {
                            break;
                        };
                        let target_host = target_host.clone();
                        let traffic = Arc::clone(&traffic_for_loop);
                        let tx_events = tx_events.clone();
                        let wake = Arc::clone(&wake);
                        conns.spawn(async move {
                            let Ok(local_stream) =
                                TcpStream::connect((target_host.as_str(), target_port)).await
                            else {
                                let _ = channel.close().await;
                                return;
                            };
                            pump_bidirectional(
                                local_stream,
                                channel,
                                traffic,
                                tx_events,
                                wake,
                                tunnel_id,
                                host_id,
                            )
                            .await;
                        });
                    }
                }
            }
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        Ok(ActiveTunnelRuntime {
            host_id,
            effective_bind_port: effective_port,
            shutdown_tx,
            accept_task: Some(accept_task),
            remote_cancel: start_guard.disarm(),
        })
    }

    async fn start_dynamic(
        &self,
        spec: &TunnelSpec,
        transport: PooledTransportHandle,
        traffic: Arc<SharedTraffic>,
    ) -> Result<ActiveTunnelRuntime, SshError> {
        let listener = TcpListener::bind((spec.bind_addr.as_str(), spec.bind_port))
            .await
            .map_err(|err| {
                SshError::Tunnel(format!(
                    "failed to bind SOCKS5 listener {}:{}: {err}",
                    spec.bind_addr, spec.bind_port
                ))
            })?;
        let effective_port = listener.local_addr().map(|a| a.port()).map_err(|err| {
            SshError::Tunnel(format!("failed to inspect bound SOCKS5 port: {err}"))
        })?;

        let (shutdown_tx, mut shutdown_rx) = watch::channel(false);
        let tunnel_id = spec.id;
        let host_id = spec.host_id;
        let tx_events = self.inner.tx_events.clone();
        let wake = Arc::clone(&self.inner.wake);
        let traffic_for_loop = Arc::clone(&traffic);

        let accept_task = tokio::spawn(async move {
            let mut conns = JoinSet::new();
            loop {
                tokio::select! {
                    biased;
                    _ = wait_for_shutdown(&mut shutdown_rx) => break,
                    Some(_) = conns.join_next(), if !conns.is_empty() => {}
                    accepted = listener.accept() => {
                        match accepted {
                            Ok((mut local_stream, peer_addr)) => {
                                let transport = transport.clone();
                                let traffic = Arc::clone(&traffic_for_loop);
                                let tx_events = tx_events.clone();
                                let wake = Arc::clone(&wake);
                                conns.spawn(async move {
                                    let Ok((target_host, target_port)) =
                                        socks5_handshake(&mut local_stream).await
                                    else {
                                        return;
                                    };
                                    let originator_ip = peer_addr.ip().to_string();
                                    let originator_port = peer_addr.port();
                                    let channel = match transport
                                        .open_direct_tcpip(
                                            &target_host,
                                            target_port,
                                            &originator_ip,
                                            originator_port,
                                        )
                                        .await
                                    {
                                        Ok(ch) => {
                                            if send_socks5_reply(&mut local_stream, 0x00)
                                                .await
                                                .is_err()
                                            {
                                                return;
                                            }
                                            ch
                                        }
                                        Err(_) => {
                                            let _ =
                                                send_socks5_reply(&mut local_stream, 0x05).await;
                                            return;
                                        }
                                    };
                                    pump_bidirectional(
                                        local_stream,
                                        channel,
                                        traffic,
                                        tx_events,
                                        wake,
                                        tunnel_id,
                                        host_id,
                                    )
                                    .await;
                                });
                            }
                            Err(_) => break,
                        }
                    }
                }
            }
            drop(listener);
            conns.abort_all();
            while conns.join_next().await.is_some() {}
        });

        Ok(ActiveTunnelRuntime {
            host_id,
            effective_bind_port: effective_port,
            shutdown_tx,
            accept_task: Some(accept_task),
            remote_cancel: None,
        })
    }

    /// Stops a running **Tunnel**, immediately releasing its local listener (or cancelling remote
    /// `tcpip-forward` on the SSH server) and aborting all active forwarded streams.
    pub async fn stop_tunnel(&self, tunnel_id: TunnelId) -> bool {
        self.inner.enabled_specs.lock().remove(&tunnel_id);
        let stopped_host = self.stop_runtime_only(tunnel_id).await;
        if let Some(host_id) = stopped_host {
            self.emit_status(tunnel_id, host_id, TunnelStatus::Stopped, None)
                .await;
            true
        } else {
            false
        }
    }

    /// Non-blocking UI-thread stop helper: spawns `stop_tunnel` on `rt` without blocking the
    /// caller (Red Line #4).
    pub fn spawn_stop_tunnel(&self, rt: &tokio::runtime::Handle, tunnel_id: TunnelId) {
        let mgr = self.clone();
        rt.spawn(async move {
            let _ = mgr.stop_tunnel(tunnel_id).await;
        });
    }

    /// Stops all active **Tunnels** asynchronously, awaiting listener/remote-forward cleanup.
    pub async fn stop_all(&self) {
        let ids: Vec<TunnelId> = self.inner.entries.lock().keys().copied().collect();
        for id in ids {
            let _ = self.stop_tunnel(id).await;
        }
    }

    /// Synchronously aborts and drops all running **Tunnel** runtimes (used during non-async
    /// `Drop` teardown on UI exit; never blocks).
    pub fn stop_all_nonblocking(&self) {
        self.inner.enabled_specs.lock().clear();
        let mut entries = self.inner.entries.lock();
        for entry in entries.values_mut() {
            entry.runtime.take();
            entry.status = TunnelStatus::Stopped;
            entry.effective_bind_port = None;
        }
    }

    /// Returns all currently enabled **Tunnel** specs for `host_id` (reconnect hook for `#16`).
    pub fn enabled_tunnels_for_host(&self, host_id: HostId) -> Vec<TunnelSpec> {
        let specs = self.inner.enabled_specs.lock();
        let mut out: Vec<TunnelSpec> = specs
            .values()
            .filter(|s| s.host_id == host_id)
            .cloned()
            .collect();
        out.sort_by_key(|s| s.id);
        out
    }

    /// Rebuilds all enabled **Tunnels** for `host_id` onto a newly authenticated **Transport
    /// Session** after reconnect (`#16`).
    pub async fn rebind_transport(
        &self,
        host_id: HostId,
        transport: PooledTransportHandle,
    ) -> Vec<(TunnelId, Result<u16, SshError>)> {
        let specs = self.enabled_tunnels_for_host(host_id);
        let mut results = Vec::with_capacity(specs.len());
        for spec in specs {
            let tid = spec.id;
            let res = self.start_tunnel_inner(spec, transport.clone(), true).await;
            results.push((tid, res));
        }
        results
    }

    /// Returns the latest status of `tunnel_id` (`TunnelStatus::Stopped` if unknown).
    pub fn status(&self, tunnel_id: TunnelId) -> TunnelStatus {
        self.inner
            .entries
            .lock()
            .get(&tunnel_id)
            .map(|e| e.status.clone())
            .unwrap_or(TunnelStatus::Stopped)
    }

    /// Returns the effective bound port of an active **Tunnel**, if running.
    pub fn effective_bind_port(&self, tunnel_id: TunnelId) -> Option<u16> {
        self.inner
            .entries
            .lock()
            .get(&tunnel_id)
            .and_then(|e| e.effective_bind_port)
    }

    /// Non-blockingly resets `tunnel_id` from `Starting` back to `Stopped` when a pending start
    /// future was cancelled/aborted before activating its runtime.
    pub fn reset_starting_to_stopped_nonblocking(&self, tunnel_id: TunnelId) {
        let host_id = {
            let mut entries = self.inner.entries.lock();
            let Some(entry) = entries.get_mut(&tunnel_id) else {
                return;
            };
            if !matches!(entry.status, TunnelStatus::Starting) || entry.runtime.is_some() {
                return;
            }
            entry.status = TunnelStatus::Stopped;
            entry.effective_bind_port = None;
            entry.spec.host_id
        };
        let _ = self.inner.tx_events.try_send(TunnelEvent::StatusChanged {
            tunnel_id,
            host_id,
            status: TunnelStatus::Stopped,
            effective_bind_port: None,
        });
        (self.inner.wake)();
    }

    /// Non-blockingly resets all currently `Starting` tunnels (with no active runtime) back to
    /// `Stopped` so aborting pending start/rebind tasks on Vault lock leaves no zombie `Starting`
    /// entries.
    pub fn reset_all_starting_nonblocking(&self) {
        let reset: Vec<(TunnelId, HostId)> = {
            let mut entries = self.inner.entries.lock();
            let mut out = Vec::new();
            for (&tunnel_id, entry) in entries.iter_mut() {
                if matches!(entry.status, TunnelStatus::Starting) && entry.runtime.is_none() {
                    entry.status = TunnelStatus::Stopped;
                    entry.effective_bind_port = None;
                    out.push((tunnel_id, entry.spec.host_id));
                }
            }
            out
        };
        for (tunnel_id, host_id) in reset {
            let _ = self.inner.tx_events.try_send(TunnelEvent::StatusChanged {
                tunnel_id,
                host_id,
                status: TunnelStatus::Stopped,
                effective_bind_port: None,
            });
            (self.inner.wake)();
        }
    }

    /// Records and emits an external startup failure (e.g., pooled SSH `acquire_session` error)
    /// for `spec` so the UI card displays a clear `TunnelStatus::Error` without disrupting other
    /// tunnels or sibling **Channels**.
    pub async fn report_external_error(&self, spec: TunnelSpec, message: String) {
        self.record_error(spec, message).await;
    }

    /// Returns the latest atomic bidirectional traffic counters for `tunnel_id`.
    pub fn traffic_snapshot(&self, tunnel_id: TunnelId) -> Option<TunnelTrafficSnapshot> {
        self.inner
            .entries
            .lock()
            .get(&tunnel_id)
            .map(|e| e.traffic.snapshot())
    }

    async fn stop_runtime_only(&self, tunnel_id: TunnelId) -> Option<HostId> {
        let (runtime, host_id) = {
            let mut entries = self.inner.entries.lock();
            let entry = entries.get_mut(&tunnel_id)?;
            entry.status = TunnelStatus::Stopped;
            entry.effective_bind_port = None;
            (entry.runtime.take(), entry.spec.host_id)
        };

        if let Some(mut rt) = runtime {
            let _ = rt.shutdown_tx.send(true);
            if let Some(task) = rt.accept_task.take() {
                let abort_handle = task.abort_handle();
                if tokio::time::timeout(Duration::from_secs(2), task)
                    .await
                    .is_err()
                {
                    abort_handle.abort();
                }
            }
            if let Some(remote) = rt.remote_cancel.take() {
                let _ = remote
                    .transport
                    .cancel_tcpip_forward(&remote.bind_addr, remote.bind_port)
                    .await;
            }
            Some(rt.host_id)
        } else {
            Some(host_id)
        }
    }

    async fn record_error(&self, spec: TunnelSpec, message: String) {
        let tunnel_id = spec.id;
        let host_id = spec.host_id;
        let status = TunnelStatus::Error(message);
        {
            let mut entries = self.inner.entries.lock();
            entries
                .entry(tunnel_id)
                .and_modify(|e| {
                    e.spec = spec.clone();
                    e.status = status.clone();
                    e.effective_bind_port = None;
                    e.runtime = None;
                })
                .or_insert_with(|| TunnelStateEntry {
                    spec,
                    status: status.clone(),
                    effective_bind_port: None,
                    traffic: Arc::new(SharedTraffic::default()),
                    runtime: None,
                });
        }
        self.emit_status(tunnel_id, host_id, status, None).await;
    }

    async fn emit_status(
        &self,
        tunnel_id: TunnelId,
        host_id: HostId,
        status: TunnelStatus,
        effective_bind_port: Option<u16>,
    ) {
        let _ = self
            .inner
            .tx_events
            .send(TunnelEvent::StatusChanged {
                tunnel_id,
                host_id,
                status,
                effective_bind_port,
            })
            .await;
        (self.inner.wake)();
    }
}

async fn wait_for_shutdown(rx: &mut watch::Receiver<bool>) {
    loop {
        if *rx.borrow() {
            return;
        }
        if rx.changed().await.is_err() {
            return;
        }
    }
}

struct ActiveConnGuard {
    traffic: Arc<SharedTraffic>,
    tx_events: mpsc::Sender<TunnelEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
    tunnel_id: TunnelId,
    host_id: HostId,
}

impl ActiveConnGuard {
    fn enter(
        traffic: Arc<SharedTraffic>,
        tx_events: mpsc::Sender<TunnelEvent>,
        wake: Arc<dyn Fn() + Send + Sync>,
        tunnel_id: TunnelId,
        host_id: HostId,
    ) -> Self {
        traffic.active_connections.fetch_add(1, Ordering::Relaxed);
        let _ = tx_events.try_send(TunnelEvent::TrafficUpdated {
            tunnel_id,
            host_id,
            traffic: traffic.snapshot(),
        });
        wake();
        Self {
            traffic,
            tx_events,
            wake,
            tunnel_id,
            host_id,
        }
    }
}

impl Drop for ActiveConnGuard {
    fn drop(&mut self) {
        self.traffic
            .active_connections
            .fetch_sub(1, Ordering::Relaxed);
        let _ = self.tx_events.try_send(TunnelEvent::TrafficUpdated {
            tunnel_id: self.tunnel_id,
            host_id: self.host_id,
            traffic: self.traffic.snapshot(),
        });
        (self.wake)();
    }
}

async fn pump_bidirectional(
    local_stream: TcpStream,
    channel: Channel<client::Msg>,
    traffic: Arc<SharedTraffic>,
    tx_events: mpsc::Sender<TunnelEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
    tunnel_id: TunnelId,
    host_id: HostId,
) {
    let _guard = ActiveConnGuard::enter(
        Arc::clone(&traffic),
        tx_events.clone(),
        Arc::clone(&wake),
        tunnel_id,
        host_id,
    );

    let (mut local_read, mut local_write) = local_stream.into_split();
    let (mut ssh_read, mut ssh_write) = tokio::io::split(channel.into_stream());

    let tx_traffic = Arc::clone(&traffic);
    let tx_events_a = tx_events.clone();
    let wake_a = Arc::clone(&wake);
    let local_to_ssh = async move {
        let _ = copy_with_counter(
            &mut local_read,
            &mut ssh_write,
            &tx_traffic,
            true,
            &tx_events_a,
            &wake_a,
            tunnel_id,
            host_id,
        )
        .await;
        let _ = ssh_write.shutdown().await;
    };

    let rx_traffic = Arc::clone(&traffic);
    let tx_events_b = tx_events.clone();
    let wake_b = Arc::clone(&wake);
    let ssh_to_local = async move {
        let _ = copy_with_counter(
            &mut ssh_read,
            &mut local_write,
            &rx_traffic,
            false,
            &tx_events_b,
            &wake_b,
            tunnel_id,
            host_id,
        )
        .await;
        let _ = local_write.shutdown().await;
    };

    tokio::join!(local_to_ssh, ssh_to_local);
}

#[allow(clippy::too_many_arguments)]
async fn copy_with_counter<R, W>(
    reader: &mut R,
    writer: &mut W,
    traffic: &SharedTraffic,
    is_tx: bool,
    tx_events: &mpsc::Sender<TunnelEvent>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    tunnel_id: TunnelId,
    host_id: HostId,
) -> std::io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = vec![0u8; STREAM_COPY_BUF_BYTES];
    let mut last_emit = Instant::now().checked_sub(TRAFFIC_EMIT_INTERVAL);

    loop {
        let n = reader.read(&mut buf).await?;
        if n == 0 {
            break;
        }
        writer.write_all(&buf[..n]).await?;
        if is_tx {
            traffic.bytes_tx.fetch_add(n as u64, Ordering::Relaxed);
        } else {
            traffic.bytes_rx.fetch_add(n as u64, Ordering::Relaxed);
        }

        if last_emit.is_none_or(|prev| prev.elapsed() >= TRAFFIC_EMIT_INTERVAL) {
            let _ = tx_events.try_send(TunnelEvent::TrafficUpdated {
                tunnel_id,
                host_id,
                traffic: traffic.snapshot(),
            });
            wake();
            last_emit = Some(Instant::now());
        }
    }
    Ok(())
}

/// Performs an RFC 1928 SOCKS5 no-auth greeting + `CONNECT` request parse, returning the
/// requested `(target_host, target_port)`.
async fn socks5_handshake(stream: &mut TcpStream) -> Result<(String, u16), SshError> {
    let mut header = [0u8; 2];
    stream.read_exact(&mut header).await?;
    if header[0] != SOCKS5_VERSION {
        return Err(SshError::Tunnel(format!(
            "unsupported SOCKS version {}",
            header[0]
        )));
    }
    let nmethods = usize::from(header[1]);
    let mut methods = vec![0u8; nmethods];
    stream.read_exact(&mut methods).await?;

    if !methods.contains(&SOCKS5_AUTH_NONE) {
        let _ = stream
            .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NO_ACCEPTABLE])
            .await;
        return Err(SshError::Tunnel(
            "SOCKS5 client did not offer no-auth method".to_owned(),
        ));
    }
    stream
        .write_all(&[SOCKS5_VERSION, SOCKS5_AUTH_NONE])
        .await?;

    let mut req = [0u8; 4];
    stream.read_exact(&mut req).await?;
    if req[0] != SOCKS5_VERSION {
        return Err(SshError::Tunnel(format!(
            "invalid SOCKS5 request version {}",
            req[0]
        )));
    }
    if req[1] != SOCKS5_CMD_CONNECT {
        let _ = send_socks5_reply(stream, 0x07).await;
        return Err(SshError::Tunnel(format!(
            "unsupported SOCKS5 command {}",
            req[1]
        )));
    }

    let target_host = match req[3] {
        SOCKS5_ATYP_IPV4 => {
            let mut octets = [0u8; 4];
            stream.read_exact(&mut octets).await?;
            Ipv4Addr::from(octets).to_string()
        }
        SOCKS5_ATYP_DOMAIN => {
            let mut len_buf = [0u8; 1];
            stream.read_exact(&mut len_buf).await?;
            let mut domain_bytes = vec![0u8; usize::from(len_buf[0])];
            stream.read_exact(&mut domain_bytes).await?;
            String::from_utf8(domain_bytes)
                .map_err(|_| SshError::Tunnel("invalid UTF-8 SOCKS5 domain name".to_owned()))?
        }
        SOCKS5_ATYP_IPV6 => {
            let mut octets = [0u8; 16];
            stream.read_exact(&mut octets).await?;
            Ipv6Addr::from(octets).to_string()
        }
        other => {
            let _ = send_socks5_reply(stream, 0x08).await;
            return Err(SshError::Tunnel(format!(
                "unsupported SOCKS5 address type {other}"
            )));
        }
    };

    let mut port_bytes = [0u8; 2];
    stream.read_exact(&mut port_bytes).await?;
    let target_port = u16::from_be_bytes(port_bytes);

    Ok((target_host, target_port))
}

async fn send_socks5_reply(stream: &mut TcpStream, rep: u8) -> std::io::Result<()> {
    // VER=5, REP=rep, RSV=0, ATYP=IPv4, BND.ADDR=0.0.0.0, BND.PORT=0
    stream
        .write_all(&[
            SOCKS5_VERSION,
            rep,
            0x00,
            SOCKS5_ATYP_IPV4,
            0,
            0,
            0,
            0,
            0,
            0,
        ])
        .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reset_starting_to_stopped_is_strictly_scoped_per_tunnel_and_host() {
        let (manager, mut rx) = TunnelManager::new(|| {});
        let spec_a = TunnelSpec::local(
            TunnelId(1),
            HostId(10),
            "host-a",
            "127.0.0.1",
            15432,
            "10.0.0.1",
            5432,
            false,
        );
        let spec_b = TunnelSpec::local(
            TunnelId(2),
            HostId(20),
            "host-b",
            "127.0.0.1",
            16379,
            "10.0.0.2",
            6379,
            false,
        );
        {
            let mut entries = manager.inner.entries.lock();
            entries.insert(
                spec_a.id,
                TunnelStateEntry {
                    spec: spec_a.clone(),
                    status: TunnelStatus::Starting,
                    effective_bind_port: None,
                    traffic: Arc::new(SharedTraffic::default()),
                    runtime: None,
                },
            );
            entries.insert(
                spec_b.id,
                TunnelStateEntry {
                    spec: spec_b.clone(),
                    status: TunnelStatus::Starting,
                    effective_bind_port: None,
                    traffic: Arc::new(SharedTraffic::default()),
                    runtime: None,
                },
            );
        }

        // Scoped reset for TunnelId(1) must reset ONLY HostId(10)'s tunnel and leave HostId(20)
        // in `Starting`.
        manager.reset_starting_to_stopped_nonblocking(TunnelId(1));
        assert_eq!(manager.status(TunnelId(1)), TunnelStatus::Stopped);
        assert_eq!(manager.status(TunnelId(2)), TunnelStatus::Starting);
        let ev = rx.try_recv().expect("scoped status event");
        assert!(matches!(
            ev,
            TunnelEvent::StatusChanged {
                tunnel_id: TunnelId(1),
                host_id: HostId(10),
                status: TunnelStatus::Stopped,
                effective_bind_port: None,
            }
        ));
        assert!(
            rx.try_recv().is_err(),
            "unrelated host must receive no reset event"
        );
    }
}

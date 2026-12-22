//! Singleflight-coalesced SSH2 `SessionPool` multiplexing multiple independent **Channels**
//! (PTY shells, SFTP, **Tunnels**, `ProxyJump` `direct-tcpip` streams) over a single
//! authenticated **Transport Session** keyed by [`TransportKey`].
//!
//! - Concurrent callers targeting the same [`TransportKey`] coalesce onto one handshake so
//!   `known_hosts` verification and authentication execute **strictly once**.
//! - Arbitrary multi-hop `ProxyJump` **Jump Chains** recursively acquire each intermediate bastion
//!   **Host** through the pool, open `direct-tcpip` -> `ChannelStream`, and nest the next hop via
//!   `russh::client::connect_stream`, verifying `known_hosts` and bridging `AuthChallenge` on
//!   every hop.
//! - Closing or dropping an individual [`MultiplexedPtyChannel`] aborts only that channel's tasks
//!   and never disconnects sibling channels sharing the **Transport Session**.

use std::collections::HashMap;
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use app_kernel::{HostId, PaneId, SessionId};
use bytes::Bytes;
use parking_lot::Mutex;
use russh::client;
use russh::{Channel, Disconnect};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use vt_core::{PTY_OUTPUT_CHANNEL_CAPACITY, PtyOutbound};

use crate::error::SshError;
use crate::session::{
    ChannelOpenedNotifier, ForwardedTcpipChannel, ForwardedTcpipRegistry, JumpHopConfig,
    SshConnectConfig, SshEvent, VardClientHandler, authenticate_credentials,
    build_russh_client_config, emit_event, resolve_known_hosts_path, run_pty_channel_io,
    validate_jump_chain,
};
use crate::{AuthChallenge, TransportKey, TransportSessionState};

const POOL_CHALLENGE_QUEUE_CAPACITY: usize = 32;
const POOL_EVENT_QUEUE_CAPACITY: usize = 128;

static NEXT_SESSION_ID: AtomicU64 = AtomicU64::new(1);
static NEXT_SLOT_ID: AtomicU64 = AtomicU64::new(1);

/// Non-blocking streams of interactive handshake challenges and lifecycle events emitted by a
/// [`SessionPool`].
pub struct SessionPoolFeed {
    /// Interactive handshake challenges from both destination **Hosts** and every bastion hop in
    /// any `ProxyJump` **Jump Chain**.
    pub rx_auth_challenges: mpsc::Receiver<AuthChallenge>,
    /// Lifecycle and channel-close events for UI `Ingest`.
    pub rx_events: mpsc::Receiver<SshEvent>,
}

/// Terminal PTY parameters for opening a multiplexed shell **Channel**.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PtyChannelConfig {
    pub term: String,
    pub cols: u16,
    pub rows: u16,
    pub pixel_w: u16,
    pub pixel_h: u16,
}

impl PtyChannelConfig {
    pub fn from_connect_config(cfg: &SshConnectConfig) -> Self {
        Self {
            term: cfg.term.clone(),
            cols: cfg.initial_cols,
            rows: cfg.initial_rows,
            pixel_w: cfg.initial_pixel_w,
            pixel_h: cfg.initial_pixel_h,
        }
    }
}

impl Default for PtyChannelConfig {
    fn default() -> Self {
        Self {
            term: "xterm-256color".to_owned(),
            cols: 80,
            rows: 24,
            pixel_w: 0,
            pixel_h: 0,
        }
    }
}

/// Owns the background I/O task for a single multiplexed PTY **Channel**.
///
/// Dropping or aborting this handle tears down **only** this PTY channel and never disconnects
/// the underlying pooled **Transport Session**.
pub struct MultiplexedPtyHandle {
    task: Option<JoinHandle<()>>,
}

impl MultiplexedPtyHandle {
    pub fn abort(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }

    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
    }
}

impl Drop for MultiplexedPtyHandle {
    fn drop(&mut self) {
        self.abort();
    }
}

/// An open, independent PTY **Channel** multiplexed over a pooled **Transport Session**.
pub struct MultiplexedPtyChannel {
    pub session_id: SessionId,
    pub handle: MultiplexedPtyHandle,
    /// Bounded (`64 x 16 KiB`) PTY byte stream toward the Pane's VT Worker.
    pub rx_pty_output: mpsc::Receiver<Bytes>,
    /// Bounded PTY outbound input/resize/signal channel (UI thread MUST use `try_send`).
    pub tx_pty_input: mpsc::Sender<PtyOutbound>,
}

/// Immediately-returned bounded channel endpoints for a non-blocking [`SessionPool::spawn_open_pty`]
/// call from the Rune UI thread (zero blocking I/O on the UI thread, Red Line #4).
pub struct PendingPooledPty {
    pub handle: MultiplexedPtyHandle,
    pub rx_pty_output: mpsc::Receiver<Bytes>,
    pub tx_pty_input: mpsc::Sender<PtyOutbound>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash)]
struct PoolSlotKey {
    transport_key: TransportKey,
    jump_endpoints: Vec<(HostId, String, String, u16)>,
}

impl PoolSlotKey {
    fn from_config(config: &SshConnectConfig) -> Self {
        Self {
            transport_key: config.transport_key(),
            jump_endpoints: config.jump_endpoints(),
        }
    }
}

#[derive(Clone)]
enum ConnectSlotState {
    InProgress,
    Ready(Arc<PooledTransport>),
    Failed(String),
}

enum PoolEntry {
    Connecting {
        slot_id: u64,
        rx: watch::Receiver<ConnectSlotState>,
        cancel: watch::Sender<bool>,
    },
    Connected(Arc<PooledTransport>),
}

struct PooledTransport {
    session_id: SessionId,
    key: TransportKey,
    handle: Arc<client::Handle<VardClientHandler>>,
    forwarded_tcpip: Arc<ForwardedTcpipRegistry>,
    /// Keeps intermediate bastion **Transport Sessions** alive for the lifetime of this nested
    /// **Jump Chain** session.
    _parent: Option<Arc<PooledTransport>>,
}

impl PooledTransport {
    fn is_closed(&self) -> bool {
        self.handle.is_closed()
    }
}

struct SessionPoolInner {
    sessions: Mutex<HashMap<PoolSlotKey, PoolEntry>>,
    tx_challenges: mpsc::Sender<AuthChallenge>,
    tx_events: mpsc::Sender<SshEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
}

/// Cloneable handle to an authenticated, pooled **Transport Session** capable of opening
/// independent session, PTY, and `direct-tcpip` **Channels**.
#[derive(Clone)]
pub struct PooledTransportHandle {
    inner: Arc<PooledTransport>,
    pool: Arc<SessionPoolInner>,
}

impl fmt::Debug for PooledTransportHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PooledTransportHandle")
            .field("session_id", &self.inner.session_id)
            .field("key", &self.inner.key)
            .field("is_closed", &self.is_closed())
            .finish()
    }
}

impl PooledTransportHandle {
    pub fn session_id(&self) -> SessionId {
        self.inner.session_id
    }

    pub fn key(&self) -> &TransportKey {
        &self.inner.key
    }

    pub fn is_closed(&self) -> bool {
        self.inner.is_closed()
    }

    /// Opens an independent SSH2 `"session"` **Channel** on this **Transport Session**.
    pub async fn open_session_channel(&self) -> Result<Channel<client::Msg>, SshError> {
        Ok(self.inner.handle.channel_open_session().await?)
    }

    /// Opens an independent SSH2 `"direct-tcpip"` **Channel** on this **Transport Session** (used
    /// by `ProxyJump` **Jump Chains**, `-L` **Tunnels**, and `-D` SOCKS5 **Tunnels**).
    pub async fn open_direct_tcpip(
        &self,
        host_to_connect: &str,
        port_to_connect: u16,
        originator_address: &str,
        originator_port: u16,
    ) -> Result<Channel<client::Msg>, SshError> {
        Ok(self
            .inner
            .handle
            .channel_open_direct_tcpip(
                host_to_connect,
                u32::from(port_to_connect),
                originator_address,
                u32::from(originator_port),
            )
            .await?)
    }

    /// Requests the remote SSH server to bind `(bind_addr, bind_port)` (`tcpip-forward`, `-R`
    /// **Tunnel**) and registers a bounded incoming `"forwarded-tcpip"` receiver on this
    /// **Transport Session**.
    ///
    /// Returns `(effective_remote_port, rx_incoming_channels)`.
    pub async fn request_tcpip_forward(
        &self,
        bind_addr: &str,
        bind_port: u16,
    ) -> Result<(u16, mpsc::Receiver<ForwardedTcpipChannel>), SshError> {
        struct PendingForwardGuard {
            transport: PooledTransportHandle,
            bind_addr: String,
            bind_port: u16,
            armed: bool,
        }

        impl Drop for PendingForwardGuard {
            fn drop(&mut self) {
                if !self.armed {
                    return;
                }
                self.transport
                    .unregister_tcpip_forward(&self.bind_addr, self.bind_port);
                let transport = self.transport.clone();
                let bind_addr = std::mem::take(&mut self.bind_addr);
                let bind_port = self.bind_port;
                if let Ok(rt) = tokio::runtime::Handle::try_current() {
                    rt.spawn(async move {
                        let _ = transport.cancel_tcpip_forward(&bind_addr, bind_port).await;
                    });
                }
            }
        }

        if bind_port != 0 {
            let rx = self.inner.forwarded_tcpip.register(bind_addr, bind_port);
            let mut guard = PendingForwardGuard {
                transport: self.clone(),
                bind_addr: bind_addr.to_owned(),
                bind_port,
                armed: true,
            };
            match self
                .inner
                .handle
                .tcpip_forward(bind_addr, u32::from(bind_port))
                .await
            {
                Ok(returned) => {
                    guard.armed = false;
                    let effective = if returned != 0 {
                        u16::try_from(returned).unwrap_or(bind_port)
                    } else {
                        bind_port
                    };
                    if effective != bind_port {
                        self.inner.forwarded_tcpip.unregister(bind_addr, bind_port);
                        let rx = self.inner.forwarded_tcpip.register(bind_addr, effective);
                        return Ok((effective, rx));
                    }
                    Ok((effective, rx))
                }
                Err(err) => {
                    guard.armed = false;
                    self.inner.forwarded_tcpip.unregister(bind_addr, bind_port);
                    Err(SshError::Protocol(err))
                }
            }
        } else {
            let allocated = self.inner.handle.tcpip_forward(bind_addr, 0).await?;
            let effective = u16::try_from(allocated).ok().filter(|p| *p != 0).ok_or_else(|| {
                SshError::Tunnel(format!(
                    "remote server returned invalid allocated port {allocated} for tcpip-forward"
                ))
            })?;
            let rx = self.inner.forwarded_tcpip.register(bind_addr, effective);
            Ok((effective, rx))
        }
    }

    /// Cancels a previously established remote `"tcpip-forward"` listener (`-R` **Tunnel**) and
    /// unregisters its incoming `"forwarded-tcpip"` route.
    pub async fn cancel_tcpip_forward(
        &self,
        bind_addr: &str,
        bind_port: u16,
    ) -> Result<(), SshError> {
        self.inner.forwarded_tcpip.unregister(bind_addr, bind_port);
        self.inner
            .handle
            .cancel_tcpip_forward(bind_addr, u32::from(bind_port))
            .await?;
        Ok(())
    }

    /// Synchronously unregisters a `"forwarded-tcpip"` route (used during abort-on-drop cleanup).
    pub fn unregister_tcpip_forward(&self, bind_addr: &str, bind_port: u16) {
        self.inner.forwarded_tcpip.unregister(bind_addr, bind_port);
    }

    /// Opens a new PTY shell **Channel** wired to bounded `64 x 16 KiB` queues on this pooled
    /// **Transport Session**.
    pub async fn open_pty_channel(
        &self,
        pty: PtyChannelConfig,
    ) -> Result<MultiplexedPtyChannel, SshError> {
        let channel = self.open_session_channel().await?;
        let (tx_pty_output, rx_pty_output) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
        let (tx_pty_input, rx_pty_input) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);

        let host_id = self.inner.key.host_id;
        let session_id = self.inner.session_id;
        let transport_keepalive = Arc::clone(&self.inner);
        let tx_events = self.pool.tx_events.clone();
        let wake = Arc::clone(&self.pool.wake);

        let task = tokio::spawn(async move {
            let _keepalive = transport_keepalive;
            match run_pty_channel_io(
                channel,
                &pty,
                tx_pty_output,
                rx_pty_input,
                Some(ChannelOpenedNotifier {
                    tx_events: &tx_events,
                    wake: &wake,
                    host_id,
                    pane_id: None,
                }),
            )
            .await
            {
                Ok(exit_status) => {
                    emit_event(
                        &tx_events,
                        &wake,
                        SshEvent::ChannelClosed {
                            host_id,
                            pane_id: None,
                            exit_status,
                        },
                    )
                    .await;
                }
                Err(err) => {
                    emit_event(
                        &tx_events,
                        &wake,
                        SshEvent::Error {
                            host_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
            }
        });

        Ok(MultiplexedPtyChannel {
            session_id,
            handle: MultiplexedPtyHandle { task: Some(task) },
            rx_pty_output,
            tx_pty_input,
        })
    }
}

/// RAII cancellation guard ensuring that if a singleflight handshake leader future is dropped
/// mid-flight, its `Connecting` slot is evicted and all coalesced followers wake immediately.
struct LeaderGuard {
    inner: Arc<SessionPoolInner>,
    slot_key: PoolSlotKey,
    slot_id: u64,
    tx: Option<watch::Sender<ConnectSlotState>>,
    completed: bool,
}

impl LeaderGuard {
    fn complete_ready(mut self, transport: Arc<PooledTransport>) {
        {
            let mut sessions = self.inner.sessions.lock();
            if matches!(
                sessions.get(&self.slot_key),
                Some(PoolEntry::Connecting { slot_id, .. }) if *slot_id == self.slot_id
            ) {
                sessions.insert(
                    self.slot_key.clone(),
                    PoolEntry::Connected(Arc::clone(&transport)),
                );
            }
        }
        self.completed = true;
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(ConnectSlotState::Ready(transport));
        }
    }

    fn complete_failed(mut self, reason: String) {
        {
            let mut sessions = self.inner.sessions.lock();
            if matches!(
                sessions.get(&self.slot_key),
                Some(PoolEntry::Connecting { slot_id, .. }) if *slot_id == self.slot_id
            ) {
                sessions.remove(&self.slot_key);
            }
        }
        self.completed = true;
        if let Some(tx) = self.tx.take() {
            let _ = tx.send(ConnectSlotState::Failed(reason));
        }
    }
}

impl Drop for LeaderGuard {
    fn drop(&mut self) {
        if !self.completed {
            {
                let mut sessions = self.inner.sessions.lock();
                if matches!(
                    sessions.get(&self.slot_key),
                    Some(PoolEntry::Connecting { slot_id, .. }) if *slot_id == self.slot_id
                ) {
                    sessions.remove(&self.slot_key);
                }
            }
            if let Some(tx) = self.tx.take() {
                let _ = tx.send(ConnectSlotState::Failed("handshake cancelled".to_owned()));
            }
        }
    }
}

/// Multiplexed SSH2 `SessionPool` indexed by [`TransportKey`].
#[derive(Clone)]
pub struct SessionPool {
    inner: Arc<SessionPoolInner>,
}

impl fmt::Debug for SessionPool {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionPool")
            .field("active_sessions", &self.active_session_count())
            .finish()
    }
}

impl SessionPool {
    /// Creates a new `SessionPool` and returns `(pool, feed)`, invoking `wake` whenever an
    /// `AuthChallenge` or `SshEvent` is published.
    pub fn new<W>(wake: W) -> (Self, SessionPoolFeed)
    where
        W: Fn() + Send + Sync + 'static,
    {
        let (tx_challenges, rx_auth_challenges) = mpsc::channel(POOL_CHALLENGE_QUEUE_CAPACITY);
        let (tx_events, rx_events) = mpsc::channel(POOL_EVENT_QUEUE_CAPACITY);
        let pool = Self {
            inner: Arc::new(SessionPoolInner {
                sessions: Mutex::new(HashMap::new()),
                tx_challenges,
                tx_events,
                wake: Arc::new(wake),
            }),
        };
        let feed = SessionPoolFeed {
            rx_auth_challenges,
            rx_events,
        };
        (pool, feed)
    }

    /// Acquires (or singleflight-coalesces) an authenticated **Transport Session** for `config`.
    ///
    /// If `config.jump_chain` is non-empty, each intermediate bastion **Host** is recursively
    /// acquired through the pool so shared bastions are also authenticated at most once, with
    /// `known_hosts` verification and `AuthChallenge` bridging enforced on every hop.
    pub async fn acquire_session(
        &self,
        config: &SshConnectConfig,
    ) -> Result<PooledTransportHandle, SshError> {
        validate_jump_chain(config.host_id, &config.jump_chain)?;
        let transport = self.acquire_transport_boxed(config.clone()).await?;
        Ok(PooledTransportHandle {
            inner: transport,
            pool: Arc::clone(&self.inner),
        })
    }

    /// Acquires the pooled **Transport Session** for `config` and opens a multiplexed PTY
    /// **Channel** on it.
    pub async fn open_pty(
        &self,
        config: &SshConnectConfig,
    ) -> Result<MultiplexedPtyChannel, SshError> {
        let transport = self.acquire_session(config).await?;
        transport
            .open_pty_channel(PtyChannelConfig::from_connect_config(config))
            .await
    }

    /// Non-blocking UI-thread entrypoint: creates the bounded `64 x 16 KiB` PTY channels
    /// immediately and spawns a background Tokio task on `rt` to acquire the pooled **Transport
    /// Session** and attach the PTY **Channel**.
    pub fn spawn_open_pty(
        &self,
        rt: &tokio::runtime::Handle,
        config: SshConnectConfig,
    ) -> PendingPooledPty {
        self.spawn_open_pty_for_pane(rt, config, None)
    }

    /// Non-blocking UI-thread entrypoint tagging lifecycle events (`ChannelOpened`, `ChannelClosed`)
    /// with the owning [`PaneId`] so multi-Pane pooled sessions update only the affected Pane.
    pub fn spawn_open_pty_for_pane(
        &self,
        rt: &tokio::runtime::Handle,
        config: SshConnectConfig,
        pane_id: Option<PaneId>,
    ) -> PendingPooledPty {
        let (tx_pty_output, rx_pty_output) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
        let (tx_pty_input, rx_pty_input) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
        let pool = self.clone();

        let task = rt.spawn(async move {
            let host_id = config.host_id;
            let pty = PtyChannelConfig::from_connect_config(&config);
            let transport = match pool.acquire_session(&config).await {
                Ok(t) => t,
                Err(err) => {
                    emit_event(
                        &pool.inner.tx_events,
                        &pool.inner.wake,
                        SshEvent::Error {
                            host_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                    return;
                }
            };

            let channel = match transport.open_session_channel().await {
                Ok(ch) => ch,
                Err(err) => {
                    emit_event(
                        &pool.inner.tx_events,
                        &pool.inner.wake,
                        SshEvent::Error {
                            host_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                    return;
                }
            };

            let _keepalive = transport.inner;
            match run_pty_channel_io(
                channel,
                &pty,
                tx_pty_output,
                rx_pty_input,
                Some(ChannelOpenedNotifier {
                    tx_events: &pool.inner.tx_events,
                    wake: &pool.inner.wake,
                    host_id,
                    pane_id,
                }),
            )
            .await
            {
                Ok(exit_status) => {
                    emit_event(
                        &pool.inner.tx_events,
                        &pool.inner.wake,
                        SshEvent::ChannelClosed {
                            host_id,
                            pane_id,
                            exit_status,
                        },
                    )
                    .await;
                }
                Err(err) => {
                    emit_event(
                        &pool.inner.tx_events,
                        &pool.inner.wake,
                        SshEvent::Error {
                            host_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
            }
        });

        PendingPooledPty {
            handle: MultiplexedPtyHandle { task: Some(task) },
            rx_pty_output,
            tx_pty_input,
        }
    }

    /// Returns the number of currently active (connected, non-closed) pooled **Transport Sessions**.
    pub fn active_session_count(&self) -> usize {
        let sessions = self.inner.sessions.lock();
        sessions
            .values()
            .filter(|entry| matches!(entry, PoolEntry::Connected(t) if !t.is_closed()))
            .count()
    }

    /// Returns `true` if the pool currently holds an active **Transport Session** for `key`.
    pub fn contains_active(&self, key: &TransportKey) -> bool {
        let sessions = self.inner.sessions.lock();
        sessions.iter().any(|(slot_key, entry)| {
            slot_key.transport_key == *key
                && matches!(entry, PoolEntry::Connected(t) if !t.is_closed())
        })
    }

    /// Returns the active [`SessionId`] for `key`, if connected.
    pub fn session_id_for(&self, key: &TransportKey) -> Option<SessionId> {
        let sessions = self.inner.sessions.lock();
        sessions.iter().find_map(|(slot_key, entry)| {
            if slot_key.transport_key != *key {
                return None;
            }
            match entry {
                PoolEntry::Connected(t) if !t.is_closed() => Some(t.session_id),
                _ => None,
            }
        })
    }

    /// Returns a cloneable [`PooledTransportHandle`] if the pool currently holds an active,
    /// non-closed **Transport Session** for `key` without blocking or initiating a handshake.
    pub fn get_connected(&self, key: &TransportKey) -> Option<PooledTransportHandle> {
        let sessions = self.inner.sessions.lock();
        sessions.iter().find_map(|(slot_key, entry)| {
            if slot_key.transport_key != *key {
                return None;
            }
            match entry {
                PoolEntry::Connected(t) if !t.is_closed() => Some(PooledTransportHandle {
                    inner: Arc::clone(t),
                    pool: Arc::clone(&self.inner),
                }),
                _ => None,
            }
        })
    }

    /// Removes and cleanly disconnects a single pooled **Transport Session** (cancelling any
    /// in-flight `Connecting` leader handshake for `key`).
    pub async fn disconnect_session(&self, key: &TransportKey) {
        let mut connected_to_close = Vec::new();
        let mut cancels = Vec::new();
        {
            let mut sessions = self.inner.sessions.lock();
            let matching_keys: Vec<PoolSlotKey> = sessions
                .keys()
                .filter(|slot_key| slot_key.transport_key == *key)
                .cloned()
                .collect();
            for slot_key in matching_keys {
                if let Some(entry) = sessions.remove(&slot_key) {
                    match entry {
                        PoolEntry::Connected(t) => connected_to_close.push(t),
                        PoolEntry::Connecting { cancel, .. } => cancels.push(cancel),
                    }
                }
            }
        }
        for cancel in cancels {
            let _ = cancel.send(true);
        }
        for transport in connected_to_close {
            let _ = transport
                .handle
                .disconnect(Disconnect::ByApplication, "session closed", "en")
                .await;
            emit_event(
                &self.inner.tx_events,
                &self.inner.wake,
                SshEvent::StateChanged {
                    host_id: transport.key.host_id,
                    state: TransportSessionState::Disconnected,
                },
            )
            .await;
        }
    }

    /// Removes and cleanly disconnects all pooled **Transport Sessions** (and cancels any
    /// in-flight `Connecting` leader handshakes).
    pub async fn disconnect_all(&self) {
        let mut drained = Vec::new();
        let mut cancels = Vec::new();
        {
            let mut sessions = self.inner.sessions.lock();
            for (_, entry) in sessions.drain() {
                match entry {
                    PoolEntry::Connected(t) => drained.push(t),
                    PoolEntry::Connecting { cancel, .. } => cancels.push(cancel),
                }
            }
        }
        for cancel in cancels {
            let _ = cancel.send(true);
        }
        for transport in drained {
            let _ = transport
                .handle
                .disconnect(Disconnect::ByApplication, "pool shutdown", "en")
                .await;
        }
    }

    fn acquire_transport_boxed(
        &self,
        config: SshConnectConfig,
    ) -> Pin<Box<dyn Future<Output = Result<Arc<PooledTransport>, SshError>> + Send + '_>> {
        Box::pin(async move {
            let slot_key = PoolSlotKey::from_config(&config);
            let key = slot_key.transport_key.clone();

            loop {
                enum SlotAction {
                    Reuse(Arc<PooledTransport>),
                    Follow(watch::Receiver<ConnectSlotState>),
                    Lead(LeaderGuard, watch::Receiver<bool>),
                }

                let action = {
                    let mut sessions = self.inner.sessions.lock();
                    match sessions.get(&slot_key) {
                        Some(PoolEntry::Connected(existing)) if !existing.is_closed() => {
                            SlotAction::Reuse(Arc::clone(existing))
                        }
                        Some(PoolEntry::Connecting { rx, .. }) => SlotAction::Follow(rx.clone()),
                        _ => {
                            // Absent or closed: claim singleflight leader slot.
                            let slot_id = NEXT_SLOT_ID.fetch_add(1, Ordering::Relaxed);
                            let (tx, rx) = watch::channel(ConnectSlotState::InProgress);
                            let (cancel_tx, cancel_rx) = watch::channel(false);
                            sessions.insert(
                                slot_key.clone(),
                                PoolEntry::Connecting {
                                    slot_id,
                                    rx,
                                    cancel: cancel_tx,
                                },
                            );
                            SlotAction::Lead(
                                LeaderGuard {
                                    inner: Arc::clone(&self.inner),
                                    slot_key: slot_key.clone(),
                                    slot_id,
                                    tx: Some(tx),
                                    completed: false,
                                },
                                cancel_rx,
                            )
                        }
                    }
                };

                match action {
                    SlotAction::Reuse(transport) => return Ok(transport),
                    SlotAction::Follow(mut rx) => loop {
                        let current = rx.borrow().clone();
                        match current {
                            ConnectSlotState::InProgress => {
                                if rx.changed().await.is_err() {
                                    return Err(SshError::HandshakeCancelled);
                                }
                            }
                            ConnectSlotState::Ready(transport) => {
                                if !transport.is_closed() {
                                    return Ok(transport);
                                }
                                // Rare race where transport closed immediately; retry loop.
                                break;
                            }
                            ConnectSlotState::Failed(msg) => {
                                return Err(SshError::PoolHandshakeFailed(msg));
                            }
                        }
                    },
                    SlotAction::Lead(guard, mut cancel_rx) => {
                        let connect_outcome = tokio::select! {
                            biased;
                            _ = wait_for_cancel(&mut cancel_rx) => Err(SshError::HandshakeCancelled),
                            res = self.connect_leader(&config, key.clone()) => res,
                        };
                        match connect_outcome {
                            Ok(transport) => {
                                guard.complete_ready(Arc::clone(&transport));
                                return Ok(transport);
                            }
                            Err(err) => {
                                let msg = err.to_string();
                                guard.complete_failed(msg.clone());
                                emit_event(
                                    &self.inner.tx_events,
                                    &self.inner.wake,
                                    SshEvent::Error {
                                        host_id: config.host_id,
                                        message: msg,
                                    },
                                )
                                .await;
                                emit_event(
                                    &self.inner.tx_events,
                                    &self.inner.wake,
                                    SshEvent::StateChanged {
                                        host_id: config.host_id,
                                        state: TransportSessionState::Disconnected,
                                    },
                                )
                                .await;
                                return Err(err);
                            }
                        }
                    }
                }
            }
        })
    }

    async fn connect_leader(
        &self,
        config: &SshConnectConfig,
        key: TransportKey,
    ) -> Result<Arc<PooledTransport>, SshError> {
        emit_event(
            &self.inner.tx_events,
            &self.inner.wake,
            SshEvent::StateChanged {
                host_id: config.host_id,
                state: TransportSessionState::Connecting,
            },
        )
        .await;

        let parent = if let Some((last_hop, prefix_hops)) = config.jump_chain.split_last() {
            let parent_cfg =
                build_parent_hop_config(last_hop, prefix_hops, config.known_hosts_path.as_ref());
            Some(self.acquire_transport_boxed(parent_cfg).await?)
        } else {
            None
        };

        let known_hosts_path = resolve_known_hosts_path(config.known_hosts_path.as_ref())?;
        let russh_cfg = build_russh_client_config(
            config.window_size,
            config.channel_buffer_size,
            config.keepalive_interval,
        );
        let forwarded_tcpip = Arc::new(ForwardedTcpipRegistry::new());
        let handler = VardClientHandler {
            host_id: config.host_id,
            host: config.host.clone(),
            port: config.port,
            known_hosts_path,
            tx_challenges: self.inner.tx_challenges.clone(),
            wake: Arc::clone(&self.inner.wake),
            forwarded_tcpip: Arc::clone(&forwarded_tcpip),
        };

        let mut handle = if let Some(ref bastion) = parent {
            let tunnel = bastion
                .handle
                .channel_open_direct_tcpip(&config.host, u32::from(config.port), "127.0.0.1", 0)
                .await?;
            client::connect_stream(russh_cfg, tunnel.into_stream(), handler).await?
        } else {
            client::connect(russh_cfg, (config.host.as_str(), config.port), handler).await?
        };

        if let Err(err) = authenticate_credentials(
            &mut handle,
            config.host_id,
            &config.user,
            &config.auth,
            config.second_factor.as_ref(),
            &self.inner.tx_challenges,
            &self.inner.wake,
        )
        .await
        {
            let _ = handle
                .disconnect(Disconnect::AuthCancelledByUser, "", "en")
                .await;
            return Err(err);
        }

        let transport = Arc::new(PooledTransport {
            session_id: SessionId(NEXT_SESSION_ID.fetch_add(1, Ordering::Relaxed)),
            key,
            handle: Arc::new(handle),
            forwarded_tcpip,
            _parent: parent,
        });

        emit_event(
            &self.inner.tx_events,
            &self.inner.wake,
            SshEvent::StateChanged {
                host_id: config.host_id,
                state: TransportSessionState::Connected,
            },
        )
        .await;

        Ok(transport)
    }
}

async fn wait_for_cancel(cancel_rx: &mut watch::Receiver<bool>) {
    loop {
        if *cancel_rx.borrow() {
            return;
        }
        if cancel_rx.changed().await.is_err() {
            // Sender dropped only when slot was removed/disconnected.
            return;
        }
    }
}

fn build_parent_hop_config(
    hop: &JumpHopConfig,
    prefix_hops: &[JumpHopConfig],
    fallback_known_hosts: Option<&std::path::PathBuf>,
) -> SshConnectConfig {
    let mut cfg = SshConnectConfig::new(
        hop.host_id,
        hop.host.clone(),
        hop.port,
        hop.user.clone(),
        hop.auth.clone(),
    );
    cfg.jump_chain = prefix_hops.to_vec();
    cfg.second_factor = hop.second_factor.clone();
    cfg.known_hosts_path = hop
        .known_hosts_path
        .clone()
        .or_else(|| fallback_known_hosts.cloned());
    cfg.window_size = hop.window_size;
    cfg.channel_buffer_size = hop.channel_buffer_size;
    cfg.keepalive_interval = hop.keepalive_interval;
    cfg
}

/// Convenience helper for converting a destination `HostId` + endpoints into a [`TransportKey`].
pub fn transport_key_for(
    host_id: HostId,
    user: impl Into<String>,
    host: impl Into<String>,
    port: u16,
    jump_chain: Vec<HostId>,
) -> TransportKey {
    TransportKey {
        host_id,
        user: user.into(),
        host: host.into(),
        port,
        jump_chain,
    }
}

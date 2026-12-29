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
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::Duration;

use app_kernel::{HostId, PaneId, SessionId};
use bytes::Bytes;
use parking_lot::Mutex;
use russh::client;
use russh::{Channel, Disconnect};
use tokio::sync::{Notify, mpsc, oneshot, watch};
use tokio::task::JoinHandle;
use vt_core::{PTY_OUTPUT_CHANNEL_CAPACITY, PtyOutbound};

use crate::error::SshError;
use crate::network_recovery::NetworkRecoveryEvent;
use crate::proxy::{ProxyConfig, connect_outer_transport};
use crate::reconnect::DisconnectNotice;
use crate::session::{
    AgentConnector, ChannelOpenedNotifier, ForwardedTcpipChannel, ForwardedTcpipRegistry,
    JumpHopConfig, SshConnectConfig, SshEvent, VardClientHandler, authenticate_credentials,
    build_russh_client_config, emit_event, initial_shell_command, resolve_known_hosts_path,
    run_pty_channel_io, validate_jump_chain,
};
use crate::{AuthChallenge, TransportKey, TransportSessionState};

const POOL_CHALLENGE_QUEUE_CAPACITY: usize = 32;
const POOL_EVENT_QUEUE_CAPACITY: usize = 128;
/// Bounded timeout for a single network-recovery reachability probe channel open.
pub const NETWORK_RECOVERY_PROBE_TIMEOUT: Duration = Duration::from_millis(1500);

/// Summary of actions initiated by [`SessionPool::trigger_network_recovery_probe`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NetworkRecoveryProbeReport {
    /// Active connected **Transport Sessions** probed with a lightweight reachability check.
    pub connected_probed: usize,
    /// Reconnecting slots woken immediately (skipping remaining backoff sleep).
    pub reconnecting_woken: usize,
    /// Disconnected/closed slots restarted from their last known configuration.
    pub reconnect_started: usize,
}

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
    pub forward_agent: bool,
}

impl PtyChannelConfig {
    pub fn from_connect_config(cfg: &SshConnectConfig) -> Self {
        Self {
            term: cfg.term.clone(),
            cols: cfg.initial_cols,
            rows: cfg.initial_rows,
            pixel_w: cfg.initial_pixel_w,
            pixel_h: cfg.initial_pixel_h,
            forward_agent: cfg.forward_agent,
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
            forward_agent: false,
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
    forward_agent: bool,
    forward_agent_connector: Option<AgentConnector>,
    proxy_key: Option<String>,
}

impl PoolSlotKey {
    fn from_config(config: &SshConnectConfig) -> Self {
        Self {
            transport_key: config.transport_key(),
            jump_endpoints: config.jump_endpoints(),
            forward_agent: config.forward_agent,
            forward_agent_connector: config
                .forward_agent
                .then(|| config.forward_agent_connector.clone()),
            proxy_key: config.proxy.as_ref().map(ProxyConfig::slot_identity),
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
    Connected {
        transport: Arc<PooledTransport>,
        monitor_cancel: watch::Sender<bool>,
    },
    Reconnecting {
        slot_id: u64,
        attempt: u32,
        rx: watch::Receiver<ConnectSlotState>,
        cancel: watch::Sender<bool>,
        manual_retry: Arc<Notify>,
    },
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
    last_configs: Mutex<HashMap<PoolSlotKey, SshConnectConfig>>,
    runtime: Mutex<Option<tokio::runtime::Handle>>,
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

    /// Opens an independent SSH2 `"session"` **Channel** on this **Transport Session** and requests
    /// an Exec command (`exec`). Does not disturb sibling PTY/SFTP/Tunnel channels.
    pub async fn open_exec_channel(&self, command: &str) -> Result<Channel<client::Msg>, SshError> {
        let channel = self.open_session_channel().await?;
        channel.exec(true, command).await?;
        Ok(channel)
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
        self.open_pty_channel_with_initial_command(pty, None).await
    }

    async fn open_pty_channel_with_initial_command(
        &self,
        pty: PtyChannelConfig,
        initial_command: Option<String>,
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
                None,
                initial_command,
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

    /// Spawns a new PTY shell **Channel** on this already-authenticated **Transport Session**,
    /// streaming remote output into an existing bounded `tx_pty_output` (so an existing Pane's
    /// `VtWorkerHandle` preserves its entire `libghostty-vt` scrollback across reconnects).
    ///
    /// - `pre_banner`: optional visual divider bytes sent into `tx_pty_output` right before shell
    ///   output begins (honest default reconnect mode).
    /// - `initial_command`: optional shell command written immediately after `request_shell`
    ///   succeeds (e.g. `auto_tmux_session` attach command).
    pub fn spawn_attach_pty_channel(
        &self,
        rt: &tokio::runtime::Handle,
        pty: PtyChannelConfig,
        pane_id: Option<PaneId>,
        tx_pty_output: mpsc::Sender<Bytes>,
        pre_banner: Option<Bytes>,
        initial_command: Option<String>,
    ) -> (MultiplexedPtyHandle, mpsc::Sender<PtyOutbound>) {
        let (tx_pty_input, rx_pty_input) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
        let transport = self.clone();
        let host_id = self.inner.key.host_id;

        let task = rt.spawn(async move {
            let channel = match transport.open_session_channel().await {
                Ok(ch) => ch,
                Err(err) => {
                    emit_event(
                        &transport.pool.tx_events,
                        &transport.pool.wake,
                        SshEvent::Error {
                            host_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                    return;
                }
            };

            let _keepalive = Arc::clone(&transport.inner);
            match run_pty_channel_io(
                channel,
                &pty,
                tx_pty_output,
                rx_pty_input,
                Some(ChannelOpenedNotifier {
                    tx_events: &transport.pool.tx_events,
                    wake: &transport.pool.wake,
                    host_id,
                    pane_id,
                }),
                pre_banner,
                initial_command,
            )
            .await
            {
                Ok(exit_status) => {
                    emit_event(
                        &transport.pool.tx_events,
                        &transport.pool.wake,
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
                        &transport.pool.tx_events,
                        &transport.pool.wake,
                        SshEvent::Error {
                            host_id,
                            message: err.to_string(),
                        },
                    )
                    .await;
                }
            }
        });

        (MultiplexedPtyHandle { task: Some(task) }, tx_pty_input)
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
    fn complete_ready(
        mut self,
        transport: Arc<PooledTransport>,
        config: SshConnectConfig,
        rx_disconnect: oneshot::Receiver<DisconnectNotice>,
    ) {
        let (monitor_cancel_tx, monitor_cancel_rx) = watch::channel(false);
        let installed = {
            let mut sessions = self.inner.sessions.lock();
            if matches!(
                sessions.get(&self.slot_key),
                Some(PoolEntry::Connecting { slot_id, .. }) if *slot_id == self.slot_id
            ) {
                sessions.insert(
                    self.slot_key.clone(),
                    PoolEntry::Connected {
                        transport: Arc::clone(&transport),
                        monitor_cancel: monitor_cancel_tx,
                    },
                );
                true
            } else {
                false
            }
        };
        if installed {
            self.inner
                .last_configs
                .lock()
                .insert(self.slot_key.clone(), config.clone());
            spawn_disconnect_monitor(
                Arc::downgrade(&self.inner),
                self.slot_key.clone(),
                transport.session_id,
                config,
                rx_disconnect,
                monitor_cancel_rx,
            );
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
                last_configs: Mutex::new(HashMap::new()),
                runtime: Mutex::new(None),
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
        let initial_command = initial_shell_command(
            config.initial_dir.as_deref(),
            config.auto_tmux_session.as_deref(),
            config.tmux_control_mode,
        );
        transport
            .open_pty_channel_with_initial_command(
                PtyChannelConfig::from_connect_config(config),
                initial_command,
            )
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
        let (handle, tx_pty_input) =
            self.spawn_open_pty_into_output(rt, config, pane_id, tx_pty_output);
        PendingPooledPty {
            handle,
            rx_pty_output,
            tx_pty_input,
        }
    }

    /// Non-blocking UI-thread entrypoint that streams PTY output into a caller-owned bounded
    /// `tx_pty_output` (enabling rebindable Pane bridges that preserve VT scrollback across
    /// reconnects without closing the VT Worker's receiver).
    pub fn spawn_open_pty_into_output(
        &self,
        rt: &tokio::runtime::Handle,
        config: SshConnectConfig,
        pane_id: Option<PaneId>,
        tx_pty_output: mpsc::Sender<Bytes>,
    ) -> (MultiplexedPtyHandle, mpsc::Sender<PtyOutbound>) {
        self.record_runtime(rt);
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
            let initial_command = initial_shell_command(
                config.initial_dir.as_deref(),
                config.auto_tmux_session.as_deref(),
                config.tmux_control_mode,
            );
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
                None,
                initial_command,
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

        (MultiplexedPtyHandle { task: Some(task) }, tx_pty_input)
    }

    fn record_runtime(&self, rt: &tokio::runtime::Handle) {
        let mut slot = self.inner.runtime.lock();
        if slot.is_none() {
            *slot = Some(rt.clone());
        }
    }

    /// Synchronously wakes any active reconnect backoff sleep for `key` (or initiates an immediate
    /// reconnect if `key` previously exhausted `max_attempts` and still has a remembered config).
    ///
    /// Strictly non-blocking — safe to invoke directly from the Rune GPU UI thread (Red Line #4).
    pub fn trigger_manual_reconnect(&self, key: &TransportKey) -> bool {
        let mut woke_any = false;
        let mut already_connected = false;
        {
            let sessions = self.inner.sessions.lock();
            for (slot_key, entry) in sessions.iter() {
                if slot_key.transport_key != *key {
                    continue;
                }
                match entry {
                    PoolEntry::Reconnecting { manual_retry, .. } => {
                        manual_retry.notify_one();
                        woke_any = true;
                    }
                    PoolEntry::Connected { transport, .. } if !transport.is_closed() => {
                        already_connected = true;
                    }
                    _ => {}
                }
            }
        }
        if woke_any {
            return true;
        }
        if already_connected {
            return false;
        }
        self.spawn_manual_reconnect_from_last_config(|slot_key| slot_key.transport_key == *key)
    }

    /// Synchronously wakes any active reconnect backoff sleep (or restarts a disconnected
    /// reconnect slot) for all pooled **Transport Sessions** belonging to `host_id`.
    ///
    /// Strictly non-blocking — safe to invoke directly from the Rune GPU UI thread (Red Line #4).
    pub fn trigger_manual_reconnect_host(&self, host_id: HostId) -> bool {
        let mut woke_any = false;
        let mut already_connected = false;
        {
            let sessions = self.inner.sessions.lock();
            for (slot_key, entry) in sessions.iter() {
                if slot_key.transport_key.host_id != host_id {
                    continue;
                }
                match entry {
                    PoolEntry::Reconnecting { manual_retry, .. } => {
                        manual_retry.notify_one();
                        woke_any = true;
                    }
                    PoolEntry::Connected { transport, .. } if !transport.is_closed() => {
                        already_connected = true;
                    }
                    _ => {}
                }
            }
        }
        if woke_any {
            return true;
        }
        if already_connected {
            return false;
        }
        self.spawn_manual_reconnect_from_last_config(|slot_key| {
            slot_key.transport_key.host_id == host_id
        })
    }

    /// Probes all active pooled **Transport Sessions** after an OS wake or network/VPN change so
    /// dead connections transition to `Reconnecting` immediately instead of waiting for the full
    /// SSH KeepAlive timeout, while any already-reconnecting slots wake without waiting out their
    /// remaining backoff sleep.
    ///
    /// Strictly non-blocking — safe to invoke directly from the Rune GPU UI thread (Red Line #4).
    pub fn trigger_network_recovery_probe(&self) -> NetworkRecoveryProbeReport {
        self.trigger_network_recovery_probe_with_timeout(NETWORK_RECOVERY_PROBE_TIMEOUT)
    }

    /// Same as [`Self::trigger_network_recovery_probe`] with an explicit reachability probe timeout.
    pub fn trigger_network_recovery_probe_with_timeout(
        &self,
        probe_timeout: Duration,
    ) -> NetworkRecoveryProbeReport {
        let mut report = NetworkRecoveryProbeReport::default();
        let rt = self
            .inner
            .runtime
            .lock()
            .clone()
            .or_else(|| tokio::runtime::Handle::try_current().ok());

        let mut to_probe: Vec<(PoolSlotKey, SessionId, Arc<PooledTransport>)> = Vec::new();
        let mut closed_slots: Vec<PoolSlotKey> = Vec::new();
        {
            let sessions = self.inner.sessions.lock();
            for (slot_key, entry) in sessions.iter() {
                match entry {
                    PoolEntry::Reconnecting { manual_retry, .. } => {
                        manual_retry.notify_one();
                        report.reconnecting_woken += 1;
                    }
                    PoolEntry::Connected { transport, .. } => {
                        if transport.is_closed() {
                            closed_slots.push(slot_key.clone());
                        } else {
                            to_probe.push((
                                slot_key.clone(),
                                transport.session_id,
                                Arc::clone(transport),
                            ));
                        }
                    }
                    PoolEntry::Connecting { .. } => {}
                }
            }
        }

        report.connected_probed = to_probe.len();
        if let Some(rt) = rt {
            for (slot_key, session_id, transport) in to_probe {
                let inner = Arc::clone(&self.inner);
                rt.spawn(async move {
                    let healthy = match tokio::time::timeout(
                        probe_timeout,
                        transport.handle.channel_open_session(),
                    )
                    .await
                    {
                        Ok(Ok(channel)) => {
                            // Healthy: close the lightweight probe channel without disturbing
                            // sibling PTY/SFTP/Tunnel channels.
                            let _ = channel.close().await;
                            true
                        }
                        _ => false,
                    };
                    if !healthy {
                        let pool = SessionPool { inner };
                        pool.force_reconnect_connected_slot(
                            &slot_key,
                            session_id,
                            "network recovery probe failed",
                        )
                        .await;
                    }
                });
            }
        }

        if !closed_slots.is_empty() {
            let started = self.spawn_manual_reconnect_from_last_config(|slot_key| {
                closed_slots.iter().any(|closed| closed == slot_key)
            });
            if started {
                report.reconnect_started += 1;
            }
        }
        report
    }

    /// Convenience seam for desktop `Ingest`: handles an injected or platform OS recovery event by
    /// triggering an immediate pooled probe/reconnect pass.
    pub fn handle_network_recovery_event(
        &self,
        event: &NetworkRecoveryEvent,
    ) -> NetworkRecoveryProbeReport {
        let _ = event;
        self.trigger_network_recovery_probe()
    }

    /// Replaces a connected slot that failed its network-recovery probe with an immediately
    /// waking `Reconnecting` slot (attempt 1 skips the initial backoff sleep) so desktop reconnect
    /// recovery rebuilds PTY/Tunnel/SFTP/Metrics channels promptly.
    async fn force_reconnect_connected_slot(
        &self,
        slot_key: &PoolSlotKey,
        expected_session_id: SessionId,
        reason: &str,
    ) -> bool {
        let Some(config) = self.inner.last_configs.lock().get(slot_key).cloned() else {
            return false;
        };
        let removed = {
            let mut sessions = self.inner.sessions.lock();
            let matches_expected = matches!(
                sessions.get(slot_key),
                Some(PoolEntry::Connected { transport, .. })
                    if transport.session_id == expected_session_id
            );
            if matches_expected {
                sessions.remove(slot_key)
            } else {
                None
            }
        };
        let Some(PoolEntry::Connected {
            transport,
            monitor_cancel,
        }) = removed
        else {
            return false;
        };
        // Stop the old disconnect monitor so it cannot start a second reconnect loop.
        let _ = monitor_cancel.send(true);

        let (tx_slot, rx_slot) = watch::channel(ConnectSlotState::InProgress);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let manual_retry = Arc::new(Notify::new());
        // Pre-arm attempt 1 so the reconnect loop skips the initial backoff sleep.
        manual_retry.notify_one();
        let slot_id = NEXT_SLOT_ID.fetch_add(1, Ordering::Relaxed);
        {
            let mut sessions = self.inner.sessions.lock();
            if sessions.contains_key(slot_key) {
                drop(sessions);
                tokio::spawn(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(3),
                        transport.handle.disconnect(
                            Disconnect::ByApplication,
                            "reconnect superseded",
                            "en",
                        ),
                    )
                    .await;
                });
                return false;
            }
            sessions.insert(
                slot_key.clone(),
                PoolEntry::Reconnecting {
                    slot_id,
                    attempt: 1,
                    rx: rx_slot,
                    cancel: cancel_tx,
                    manual_retry: Arc::clone(&manual_retry),
                },
            );
        }
        tokio::spawn(async move {
            let _ = tokio::time::timeout(
                Duration::from_secs(3),
                transport.handle.disconnect(
                    Disconnect::ByApplication,
                    "network recovery reconnect",
                    "en",
                ),
            )
            .await;
        });
        let weak_inner = Arc::downgrade(&self.inner);
        tokio::spawn(run_reconnect_loop(
            weak_inner,
            slot_key.clone(),
            slot_id,
            config,
            tx_slot,
            cancel_rx,
            manual_retry,
            Some(DisconnectNotice {
                reason: reason.to_owned(),
                is_keepalive_timeout: false,
            }),
        ));
        true
    }

    fn spawn_manual_reconnect_from_last_config(
        &self,
        predicate: impl Fn(&PoolSlotKey) -> bool,
    ) -> bool {
        let rt = self
            .inner
            .runtime
            .lock()
            .clone()
            .or_else(|| tokio::runtime::Handle::try_current().ok());
        let Some(rt) = rt else {
            return false;
        };

        let matching: Vec<(PoolSlotKey, SshConnectConfig)> = {
            let configs = self.inner.last_configs.lock();
            configs
                .iter()
                .filter(|(slot_key, _)| predicate(slot_key))
                .map(|(k, v)| (k.clone(), v.clone()))
                .collect()
        };
        if matching.is_empty() {
            return false;
        }

        let mut started = false;
        for (slot_key, config) in matching {
            let (tx_slot, rx_slot) = watch::channel(ConnectSlotState::InProgress);
            let (cancel_tx, cancel_rx) = watch::channel(false);
            let manual_retry = Arc::new(Notify::new());
            // Wake attempt 1 immediately without waiting for `initial_backoff`.
            manual_retry.notify_one();
            let slot_id = NEXT_SLOT_ID.fetch_add(1, Ordering::Relaxed);
            {
                let mut sessions = self.inner.sessions.lock();
                if matches!(
                    sessions.get(&slot_key),
                    Some(PoolEntry::Connected { transport, .. }) if !transport.is_closed()
                ) || matches!(
                    sessions.get(&slot_key),
                    Some(PoolEntry::Connecting { .. } | PoolEntry::Reconnecting { .. })
                ) {
                    continue;
                }
                sessions.insert(
                    slot_key.clone(),
                    PoolEntry::Reconnecting {
                        slot_id,
                        attempt: 1,
                        rx: rx_slot,
                        cancel: cancel_tx,
                        manual_retry: Arc::clone(&manual_retry),
                    },
                );
            }
            let weak_inner = Arc::downgrade(&self.inner);
            rt.spawn(async move {
                run_reconnect_loop(
                    weak_inner,
                    slot_key,
                    slot_id,
                    config,
                    tx_slot,
                    cancel_rx,
                    manual_retry,
                    None,
                )
                .await;
            });
            started = true;
        }
        started
    }

    /// Returns the number of currently active (connected, non-closed) pooled **Transport Sessions**.
    pub fn active_session_count(&self) -> usize {
        let sessions = self.inner.sessions.lock();
        sessions
            .values()
            .filter(|entry| matches!(entry, PoolEntry::Connected { transport, .. } if !transport.is_closed()))
            .count()
    }

    /// Returns `true` if the pool currently holds an active **Transport Session** for `key`.
    pub fn contains_active(&self, key: &TransportKey) -> bool {
        let sessions = self.inner.sessions.lock();
        sessions.iter().any(|(slot_key, entry)| {
            slot_key.transport_key == *key
                && matches!(entry, PoolEntry::Connected { transport, .. } if !transport.is_closed())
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
                PoolEntry::Connected { transport, .. } if !transport.is_closed() => {
                    Some(transport.session_id)
                }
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
                PoolEntry::Connected { transport, .. } if !transport.is_closed() => {
                    Some(PooledTransportHandle {
                        inner: Arc::clone(transport),
                        pool: Arc::clone(&self.inner),
                    })
                }
                _ => None,
            }
        })
    }

    /// Removes and cleanly disconnects a single pooled **Transport Session** (cancelling any
    /// in-flight `Connecting` leader handshake or active `Reconnecting` backoff loop for `key`).
    pub async fn disconnect_session(&self, key: &TransportKey) {
        let mut connected_to_close = Vec::new();
        let mut cancels = Vec::new();
        let mut cancelled_reconnecting_hosts = Vec::new();
        {
            self.inner
                .last_configs
                .lock()
                .retain(|slot_key, _| slot_key.transport_key != *key);
            let mut sessions = self.inner.sessions.lock();
            let matching_keys: Vec<PoolSlotKey> = sessions
                .keys()
                .filter(|slot_key| slot_key.transport_key == *key)
                .cloned()
                .collect();
            for slot_key in matching_keys {
                if let Some(entry) = sessions.remove(&slot_key) {
                    match entry {
                        PoolEntry::Connected {
                            transport,
                            monitor_cancel,
                        } => {
                            cancels.push(monitor_cancel);
                            connected_to_close.push(transport);
                        }
                        PoolEntry::Connecting { cancel, .. } => cancels.push(cancel),
                        PoolEntry::Reconnecting { cancel, .. } => {
                            cancels.push(cancel);
                            cancelled_reconnecting_hosts.push(slot_key.transport_key.host_id);
                        }
                    }
                }
            }
        }
        for cancel in cancels {
            let _ = cancel.send(true);
        }
        for host_id in cancelled_reconnecting_hosts {
            emit_event(
                &self.inner.tx_events,
                &self.inner.wake,
                SshEvent::StateChanged {
                    host_id,
                    state: TransportSessionState::Disconnected,
                },
            )
            .await;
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
    /// in-flight `Connecting` leader handshakes or `Reconnecting` backoff loops).
    pub async fn disconnect_all(&self) {
        let mut drained = Vec::new();
        let mut cancels = Vec::new();
        {
            self.inner.last_configs.lock().clear();
            let mut sessions = self.inner.sessions.lock();
            for (_, entry) in sessions.drain() {
                match entry {
                    PoolEntry::Connected {
                        transport,
                        monitor_cancel,
                    } => {
                        cancels.push(monitor_cancel);
                        drained.push(transport);
                    }
                    PoolEntry::Connecting { cancel, .. }
                    | PoolEntry::Reconnecting { cancel, .. } => cancels.push(cancel),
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
            if let Ok(rt) = tokio::runtime::Handle::try_current() {
                self.record_runtime(&rt);
            }
            let slot_key = PoolSlotKey::from_config(&config);
            let key = slot_key.transport_key.clone();

            loop {
                enum SlotAction {
                    Reuse(Arc<PooledTransport>),
                    Follow(watch::Receiver<ConnectSlotState>),
                    Lead(Box<LeaderGuard>, watch::Receiver<bool>),
                }

                let action = {
                    let mut sessions = self.inner.sessions.lock();
                    match sessions.get(&slot_key) {
                        Some(PoolEntry::Connected { transport, .. }) if !transport.is_closed() => {
                            SlotAction::Reuse(Arc::clone(transport))
                        }
                        Some(PoolEntry::Connecting { rx, .. }) => SlotAction::Follow(rx.clone()),
                        Some(PoolEntry::Reconnecting {
                            rx, manual_retry, ..
                        }) => {
                            manual_retry.notify_one();
                            SlotAction::Follow(rx.clone())
                        }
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
                                Box::new(LeaderGuard {
                                    inner: Arc::clone(&self.inner),
                                    slot_key: slot_key.clone(),
                                    slot_id,
                                    tx: Some(tx),
                                    completed: false,
                                }),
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
                            res = self.connect_leader(&config, key.clone(), true) => res,
                        };
                        match connect_outcome {
                            Ok((transport, rx_disconnect)) => {
                                guard.complete_ready(
                                    Arc::clone(&transport),
                                    config.clone(),
                                    rx_disconnect,
                                );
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
        emit_state_transitions: bool,
    ) -> Result<(Arc<PooledTransport>, oneshot::Receiver<DisconnectNotice>), SshError> {
        if emit_state_transitions {
            emit_event(
                &self.inner.tx_events,
                &self.inner.wake,
                SshEvent::StateChanged {
                    host_id: config.host_id,
                    state: TransportSessionState::Connecting,
                },
            )
            .await;
        }

        let parent = if let Some((last_hop, prefix_hops)) = config.jump_chain.split_last() {
            let parent_cfg = build_parent_hop_config(
                last_hop,
                prefix_hops,
                config.known_hosts_path.as_ref(),
                config.proxy.as_ref(),
            );
            Some(self.acquire_transport_boxed(parent_cfg).await?)
        } else {
            None
        };

        let known_hosts_path = resolve_known_hosts_path(config.known_hosts_path.as_ref())?;
        let russh_cfg = build_russh_client_config(
            config.window_size,
            config.channel_buffer_size,
            config.keepalive_interval,
            config.keepalive_max,
        );
        let forwarded_tcpip = Arc::new(ForwardedTcpipRegistry::new());
        let (tx_disconnect, rx_disconnect) = oneshot::channel();
        let handler = VardClientHandler {
            host_id: config.host_id,
            host: config.host.clone(),
            port: config.port,
            known_hosts_path,
            tx_challenges: self.inner.tx_challenges.clone(),
            wake: Arc::clone(&self.inner.wake),
            forwarded_tcpip: Arc::clone(&forwarded_tcpip),
            tx_disconnect: Some(tx_disconnect),
            forward_agent: config.forward_agent,
            forward_agent_connector: config.forward_agent_connector.clone(),
            forward_agent_confirm: config.forward_agent_confirm,
            forward_agent_confirm_timeout: config.forward_agent_confirm_timeout,
            agent_forward_approvals: Arc::new(parking_lot::Mutex::new(
                std::collections::HashSet::new(),
            )),
            agent_forward_cancel: watch::channel(false).0,
        };

        let mut handle = if let Some(ref bastion) = parent {
            let tunnel = bastion
                .handle
                .channel_open_direct_tcpip(&config.host, u32::from(config.port), "127.0.0.1", 0)
                .await?;
            client::connect_stream(russh_cfg, tunnel.into_stream(), handler).await?
        } else {
            let stream = connect_outer_transport(
                config.proxy.as_ref(),
                &config.host,
                config.port,
                &config.user,
            )
            .await?;
            client::connect_stream(russh_cfg, stream, handler).await?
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

        if emit_state_transitions {
            emit_event(
                &self.inner.tx_events,
                &self.inner.wake,
                SshEvent::StateChanged {
                    host_id: config.host_id,
                    state: TransportSessionState::Connected,
                },
            )
            .await;
        }

        Ok((transport, rx_disconnect))
    }
}

fn spawn_disconnect_monitor(
    weak_inner: Weak<SessionPoolInner>,
    slot_key: PoolSlotKey,
    expected_session_id: SessionId,
    config: SshConnectConfig,
    rx_disconnect: oneshot::Receiver<DisconnectNotice>,
    mut monitor_cancel_rx: watch::Receiver<bool>,
) {
    tokio::spawn(async move {
        let notice = tokio::select! {
            biased;
            _ = wait_for_cancel(&mut monitor_cancel_rx) => return,
            res = rx_disconnect => res.unwrap_or_else(|_| DisconnectNotice::transport_closed()),
        };

        if *monitor_cancel_rx.borrow() {
            return;
        }

        let Some(inner) = weak_inner.upgrade() else {
            return;
        };

        if !config.reconnect_policy.allows_attempt(1) {
            let removed = {
                let mut sessions = inner.sessions.lock();
                if matches!(
                    sessions.get(&slot_key),
                    Some(PoolEntry::Connected { transport, .. })
                        if transport.session_id == expected_session_id
                ) {
                    sessions.remove(&slot_key);
                    true
                } else {
                    false
                }
            };
            if removed {
                emit_event(
                    &inner.tx_events,
                    &inner.wake,
                    SshEvent::Error {
                        host_id: config.host_id,
                        message: notice.reason,
                    },
                )
                .await;
                emit_event(
                    &inner.tx_events,
                    &inner.wake,
                    SshEvent::StateChanged {
                        host_id: config.host_id,
                        state: TransportSessionState::Disconnected,
                    },
                )
                .await;
            }
            return;
        }

        let (tx_slot, rx_slot) = watch::channel(ConnectSlotState::InProgress);
        let (cancel_tx, cancel_rx) = watch::channel(false);
        let manual_retry = Arc::new(Notify::new());
        let slot_id = NEXT_SLOT_ID.fetch_add(1, Ordering::Relaxed);

        let transitioned = {
            let mut sessions = inner.sessions.lock();
            if matches!(
                sessions.get(&slot_key),
                Some(PoolEntry::Connected { transport, .. })
                    if transport.session_id == expected_session_id
            ) {
                sessions.insert(
                    slot_key.clone(),
                    PoolEntry::Reconnecting {
                        slot_id,
                        attempt: 1,
                        rx: rx_slot,
                        cancel: cancel_tx,
                        manual_retry: Arc::clone(&manual_retry),
                    },
                );
                true
            } else {
                false
            }
        };

        if !transitioned {
            return;
        }

        // Drop strong `Arc` before entering the long-lived reconnect loop so dropping `SessionPool`
        // cleans up cleanly without reference cycles.
        drop(inner);

        run_reconnect_loop(
            weak_inner,
            slot_key,
            slot_id,
            config,
            tx_slot,
            cancel_rx,
            manual_retry,
            Some(notice),
        )
        .await;
    });
}

#[allow(clippy::too_many_arguments)]
async fn run_reconnect_loop(
    weak_inner: Weak<SessionPoolInner>,
    slot_key: PoolSlotKey,
    slot_id: u64,
    config: SshConnectConfig,
    tx_slot: watch::Sender<ConnectSlotState>,
    mut cancel_rx: watch::Receiver<bool>,
    manual_retry: Arc<Notify>,
    initial_notice: Option<DisconnectNotice>,
) {
    let key = slot_key.transport_key.clone();
    let host_id = config.host_id;

    if let Some(inner) = weak_inner.upgrade() {
        if let Some(notice) = initial_notice {
            let _ = notice.is_keepalive_timeout;
            emit_event(
                &inner.tx_events,
                &inner.wake,
                SshEvent::Error {
                    host_id,
                    message: notice.reason,
                },
            )
            .await;
        }
        emit_event(
            &inner.tx_events,
            &inner.wake,
            SshEvent::StateChanged {
                host_id,
                state: TransportSessionState::Reconnecting { attempt: 1 },
            },
        )
        .await;
    } else {
        return;
    }

    let mut attempt = 1u32;
    loop {
        let delay = config.reconnect_policy.backoff_for_attempt(attempt);
        tokio::select! {
            biased;
            _ = wait_for_cancel(&mut cancel_rx) => {
                if let Some(inner) = weak_inner.upgrade() {
                    remove_reconnecting_slot(&inner, &slot_key, slot_id);
                }
                let _ = tx_slot.send(ConnectSlotState::Failed("reconnect cancelled".to_owned()));
                return;
            }
            _ = manual_retry.notified() => {}
            _ = tokio::time::sleep(delay) => {}
        }

        if *cancel_rx.borrow() {
            if let Some(inner) = weak_inner.upgrade() {
                remove_reconnecting_slot(&inner, &slot_key, slot_id);
            }
            let _ = tx_slot.send(ConnectSlotState::Failed("reconnect cancelled".to_owned()));
            return;
        }

        let Some(pool_arc) = weak_inner.upgrade() else {
            return;
        };
        let pool = SessionPool { inner: pool_arc };
        let connect_outcome = tokio::select! {
            biased;
            _ = wait_for_cancel(&mut cancel_rx) => {
                remove_reconnecting_slot(&pool.inner, &slot_key, slot_id);
                let _ = tx_slot.send(ConnectSlotState::Failed("reconnect cancelled".to_owned()));
                return;
            }
            res = pool.connect_leader(&config, key.clone(), false) => res,
        };

        match connect_outcome {
            Ok((new_transport, new_rx_disconnect)) => {
                let (monitor_cancel_tx, monitor_cancel_rx) = watch::channel(false);
                let installed = {
                    let mut sessions = pool.inner.sessions.lock();
                    if matches!(
                        sessions.get(&slot_key),
                        Some(PoolEntry::Reconnecting { slot_id: id, .. }) if *id == slot_id
                    ) {
                        sessions.insert(
                            slot_key.clone(),
                            PoolEntry::Connected {
                                transport: Arc::clone(&new_transport),
                                monitor_cancel: monitor_cancel_tx,
                            },
                        );
                        true
                    } else {
                        false
                    }
                };
                if !installed {
                    let _ = new_transport
                        .handle
                        .disconnect(Disconnect::ByApplication, "reconnect superseded", "en")
                        .await;
                    return;
                }
                let _ = tx_slot.send(ConnectSlotState::Ready(Arc::clone(&new_transport)));
                emit_event(
                    &pool.inner.tx_events,
                    &pool.inner.wake,
                    SshEvent::StateChanged {
                        host_id,
                        state: TransportSessionState::Connected,
                    },
                )
                .await;
                emit_event(
                    &pool.inner.tx_events,
                    &pool.inner.wake,
                    SshEvent::TransportReconnected {
                        host_id,
                        transport_key: key,
                        session_id: new_transport.session_id,
                        attempts: attempt,
                    },
                )
                .await;
                spawn_disconnect_monitor(
                    Arc::downgrade(&pool.inner),
                    slot_key,
                    new_transport.session_id,
                    config,
                    new_rx_disconnect,
                    monitor_cancel_rx,
                );
                return;
            }
            Err(err) => {
                let msg = err.to_string();
                emit_event(
                    &pool.inner.tx_events,
                    &pool.inner.wake,
                    SshEvent::Error {
                        host_id,
                        message: msg.clone(),
                    },
                )
                .await;

                let next_attempt = attempt.saturating_add(1);
                if !config.reconnect_policy.allows_attempt(next_attempt) {
                    remove_reconnecting_slot(&pool.inner, &slot_key, slot_id);
                    let _ = tx_slot.send(ConnectSlotState::Failed(msg));
                    emit_event(
                        &pool.inner.tx_events,
                        &pool.inner.wake,
                        SshEvent::StateChanged {
                            host_id,
                            state: TransportSessionState::Disconnected,
                        },
                    )
                    .await;
                    return;
                }

                attempt = next_attempt;
                let still_active = {
                    let mut sessions = pool.inner.sessions.lock();
                    if let Some(PoolEntry::Reconnecting {
                        slot_id: id,
                        attempt: cur_attempt,
                        ..
                    }) = sessions.get_mut(&slot_key)
                        && *id == slot_id
                    {
                        *cur_attempt = attempt;
                        true
                    } else {
                        false
                    }
                };
                if !still_active {
                    return;
                }
                emit_event(
                    &pool.inner.tx_events,
                    &pool.inner.wake,
                    SshEvent::StateChanged {
                        host_id,
                        state: TransportSessionState::Reconnecting { attempt },
                    },
                )
                .await;
            }
        }
    }
}

fn remove_reconnecting_slot(inner: &SessionPoolInner, slot_key: &PoolSlotKey, slot_id: u64) {
    let mut sessions = inner.sessions.lock();
    if matches!(
        sessions.get(slot_key),
        Some(PoolEntry::Reconnecting { slot_id: id, .. }) if *id == slot_id
    ) {
        sessions.remove(slot_key);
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
    outer_proxy: Option<&ProxyConfig>,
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
    cfg.keepalive_max = hop.keepalive_max;
    cfg.proxy = if prefix_hops.is_empty() {
        hop.proxy.clone().or_else(|| outer_proxy.cloned())
    } else {
        outer_proxy.cloned()
    };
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

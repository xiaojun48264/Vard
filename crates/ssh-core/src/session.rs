//! Real `russh` SSH2 single-connection PTY `Channel` transport with:
//! - `~/.ssh/known_hosts` verification (TOFU prompt, mismatch hard-block + explicit override)
//! - Non-blocking `AuthChallenge` / `AuthResponse` (`oneshot`) handshake bridge
//! - Password, private key (Ed25519 / RSA + passphrase challenge), SSH Agent, and
//!   Keyboard-Interactive authentication
//! - Bounded `64 x 16 KiB` PTY output channel with end-to-end SSH2 `WINDOW_ADJUST` backpressure
//! - `PtySignal` -> `russh::Sig` mapping at the `ssh-core` boundary

use std::collections::{HashMap, HashSet};
use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use app_kernel::{ChallengeId, HostId, PaneId, SessionId};
use bytes::Bytes;
use parking_lot::Mutex as SyncMutex;
use russh::client::{self, AuthResult, KeyboardInteractiveAuthResponse};
use russh::keys::agent::client::AgentClient;
use russh::keys::{
    Certificate, PrivateKey, PrivateKeyWithHashAlg, PublicKeyOrCertificate, decode_secret_key,
};
use russh::{ChannelMsg, Disconnect, Sig};
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use vt_core::{PTY_OUTPUT_CHANNEL_CAPACITY, PTY_OUTPUT_CHUNK_MAX_BYTES, PtyOutbound, PtySignal};
use zeroize::Zeroizing;

use crate::cert::{
    current_epoch_secs, ensure_certificate_currently_valid, load_openssh_user_certificate,
    parse_openssh_user_certificate, resolve_certificate_path,
};
use crate::error::SshError;
use crate::fido2::{Fido2AuthConfig, Fido2Authenticator, authenticate_fido2};
use crate::fido2_platform::PlatformFido2Authenticator;
use crate::known_hosts::{
    KnownHostStatus, append_known_host, check_known_host, default_known_hosts_path,
    replace_known_host,
};
use crate::pool::PtyChannelConfig;
use crate::proxy::{ProxyConfig, connect_outer_transport};
use crate::reconnect::{
    DEFAULT_KEEPALIVE_INTERVAL, DEFAULT_KEEPALIVE_MAX, DisconnectNotice, ReconnectPolicy,
};
use crate::totp::TotpAuthMode;
use crate::{AuthChallenge, AuthChallengeKind, AuthResponse, TransportKey, TransportSessionState};

/// Default SSH2 channel receive window (256 KiB): small enough to propagate `WINDOW_ADJUST`
/// backpressure rapidly when a Pane's bounded `64 x 16 KiB` queue fills, while maintaining high
/// interactive throughput.
pub const DEFAULT_SSH_WINDOW_SIZE: u32 = 256 * 1024;
/// Tight internal `russh` channel message buffer so pausing `read_half.wait()` stops `WINDOW_ADJUST`
/// promptly and keeps in-flight memory strictly bounded.
pub const DEFAULT_SSH_CHANNEL_BUFFER_SIZE: usize = 16;

const AUTH_CHALLENGE_QUEUE_CAPACITY: usize = 16;
const SSH_EVENT_QUEUE_CAPACITY: usize = 64;

static NEXT_CHALLENGE_ID: AtomicU64 = AtomicU64::new(1);

/// Maps protocol-agnostic `vt_core::PtySignal` to `russh::Sig` at the `ssh-core` boundary.
pub fn map_pty_signal(signal: PtySignal) -> Sig {
    match signal {
        PtySignal::Int => Sig::INT,
        PtySignal::Term => Sig::TERM,
        PtySignal::Kill => Sig::KILL,
        PtySignal::Hup => Sig::HUP,
        PtySignal::Quit => Sig::QUIT,
        PtySignal::Winch => Sig::Custom("WINCH".to_owned()),
    }
}

/// How `ssh-core` connects to an SSH Agent.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub enum AgentConnector {
    /// Platform default SSH Agent (`SSH_AUTH_SOCK` on Unix; OpenSSH named pipe / Pageant on Windows).
    System,
    /// Explicit TCP stream endpoint (primarily for cross-platform in-process agent integration tests).
    Tcp(SocketAddr),
}

/// Supported authentication methods for SSH connections.
#[derive(Clone)]
pub enum SshAuthMethod {
    Password(String),
    /// Prompts the user interactively for the SSH password via `AuthChallenge` and authenticates
    /// with standard SSH `password` auth (without persisting the password on disk).
    PasswordPrompt,
    PrivateKeyPem {
        pem: String,
        passphrase: Option<String>,
        key_label: String,
        certificate_openssh: Option<String>,
    },
    PrivateKeyFile {
        path: PathBuf,
        passphrase: Option<String>,
        certificate_path: Option<PathBuf>,
    },
    Agent(AgentConnector),
    KeyboardInteractive,
    Totp(TotpAuthMode),
    Fido2(Fido2AuthConfig),
    /// Loads an OpenSSH `sk-*` hardware key handle file off the UI thread and authenticates via
    /// the supplied authenticator (or [`PlatformFido2Authenticator::new()`] when `None`).
    Fido2File {
        path: PathBuf,
        passphrase: Option<String>,
        certificate_path: Option<PathBuf>,
        application_override: Option<String>,
        user_verification_required: bool,
        authenticator: Option<Arc<dyn Fido2Authenticator>>,
    },
}

impl PartialEq for SshAuthMethod {
    fn eq(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Password(a), Self::Password(b)) => a == b,
            (Self::PasswordPrompt, Self::PasswordPrompt) => true,
            (
                Self::PrivateKeyPem {
                    pem: p1,
                    passphrase: pp1,
                    key_label: l1,
                    certificate_openssh: c1,
                },
                Self::PrivateKeyPem {
                    pem: p2,
                    passphrase: pp2,
                    key_label: l2,
                    certificate_openssh: c2,
                },
            ) => p1 == p2 && pp1 == pp2 && l1 == l2 && c1 == c2,
            (
                Self::PrivateKeyFile {
                    path: p1,
                    passphrase: pp1,
                    certificate_path: c1,
                },
                Self::PrivateKeyFile {
                    path: p2,
                    passphrase: pp2,
                    certificate_path: c2,
                },
            ) => p1 == p2 && pp1 == pp2 && c1 == c2,
            (Self::Agent(a), Self::Agent(b)) => a == b,
            (Self::KeyboardInteractive, Self::KeyboardInteractive) => true,
            (Self::Totp(a), Self::Totp(b)) => a == b,
            (Self::Fido2(a), Self::Fido2(b)) => a == b,
            (
                Self::Fido2File {
                    path: p1,
                    passphrase: pp1,
                    certificate_path: c1,
                    application_override: ao1,
                    user_verification_required: uv1,
                    authenticator: a1,
                },
                Self::Fido2File {
                    path: p2,
                    passphrase: pp2,
                    certificate_path: c2,
                    application_override: ao2,
                    user_verification_required: uv2,
                    authenticator: a2,
                },
            ) => {
                p1 == p2
                    && pp1 == pp2
                    && c1 == c2
                    && ao1 == ao2
                    && uv1 == uv2
                    && match (a1, a2) {
                        (Some(x), Some(y)) => Arc::ptr_eq(x, y),
                        (None, None) => true,
                        _ => false,
                    }
            }
            _ => false,
        }
    }
}

impl Eq for SshAuthMethod {}

impl fmt::Debug for SshAuthMethod {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password(_) => f.debug_tuple("Password").field(&"<redacted>").finish(),
            Self::PasswordPrompt => f.write_str("PasswordPrompt"),
            Self::PrivateKeyPem {
                passphrase,
                key_label,
                certificate_openssh,
                ..
            } => f
                .debug_struct("PrivateKeyPem")
                .field("pem", &"<redacted>")
                .field("passphrase", &passphrase.as_ref().map(|_| "<redacted>"))
                .field("key_label", key_label)
                .field("has_certificate", &certificate_openssh.is_some())
                .finish(),
            Self::PrivateKeyFile {
                path,
                passphrase,
                certificate_path,
            } => f
                .debug_struct("PrivateKeyFile")
                .field("path", path)
                .field("passphrase", &passphrase.as_ref().map(|_| "<redacted>"))
                .field("certificate_path", certificate_path)
                .finish(),
            Self::Agent(connector) => f.debug_tuple("Agent").field(connector).finish(),
            Self::KeyboardInteractive => f.write_str("KeyboardInteractive"),
            Self::Totp(mode) => f.debug_tuple("Totp").field(mode).finish(),
            Self::Fido2(cfg) => f.debug_tuple("Fido2").field(cfg).finish(),
            Self::Fido2File {
                path,
                passphrase,
                certificate_path,
                application_override,
                user_verification_required,
                authenticator,
            } => f
                .debug_struct("Fido2File")
                .field("path", path)
                .field("passphrase", &passphrase.as_ref().map(|_| "<redacted>"))
                .field("certificate_path", certificate_path)
                .field("application_override", application_override)
                .field("user_verification_required", user_verification_required)
                .field("authenticator", &authenticator.as_ref().map(|a| a.label()))
                .finish(),
        }
    }
}

/// Configuration for one intermediate bastion **Host** in a `ProxyJump` **Jump Chain**.
#[derive(Clone)]
pub struct JumpHopConfig {
    pub host_id: HostId,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: SshAuthMethod,
    /// Optional second-factor TOTP when this bastion returns `partial_success`.
    pub second_factor: Option<TotpAuthMode>,
    /// Override for `~/.ssh/known_hosts` (falls back to destination `known_hosts_path`, then
    /// `~/.ssh/known_hosts`).
    pub known_hosts_path: Option<PathBuf>,
    pub window_size: u32,
    pub channel_buffer_size: usize,
    pub keepalive_interval: Option<Duration>,
    pub keepalive_max: usize,
    /// Optional outbound proxy or `ProxyCommand` used when this hop is the outermost transport.
    pub proxy: Option<ProxyConfig>,
}

impl JumpHopConfig {
    pub fn new(
        host_id: HostId,
        host: impl Into<String>,
        port: u16,
        user: impl Into<String>,
        auth: SshAuthMethod,
    ) -> Self {
        Self {
            host_id,
            host: host.into(),
            port,
            user: user.into(),
            auth,
            second_factor: None,
            known_hosts_path: None,
            window_size: DEFAULT_SSH_WINDOW_SIZE,
            channel_buffer_size: DEFAULT_SSH_CHANNEL_BUFFER_SIZE,
            keepalive_interval: Some(DEFAULT_KEEPALIVE_INTERVAL),
            keepalive_max: DEFAULT_KEEPALIVE_MAX,
            proxy: None,
        }
    }
}

impl fmt::Debug for JumpHopConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JumpHopConfig")
            .field("host_id", &self.host_id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("auth", &self.auth)
            .field("second_factor", &self.second_factor)
            .field("known_hosts_path", &self.known_hosts_path)
            .field("window_size", &self.window_size)
            .field("channel_buffer_size", &self.channel_buffer_size)
            .field("keepalive_interval", &self.keepalive_interval)
            .field("keepalive_max", &self.keepalive_max)
            .field("proxy", &self.proxy)
            .finish()
    }
}

/// Configuration for establishing an SSH2 Transport Session (direct or via a `ProxyJump` **Jump Chain**).
#[derive(Clone)]
pub struct SshConnectConfig {
    pub host_id: HostId,
    pub host: String,
    pub port: u16,
    pub user: String,
    pub auth: SshAuthMethod,
    /// Ordered intermediate bastion **Hosts** traversed to reach this destination **Host**.
    pub jump_chain: Vec<JumpHopConfig>,
    /// Optional second-factor TOTP when primary auth completes with `partial_success`.
    pub second_factor: Option<TotpAuthMode>,
    /// Override for `~/.ssh/known_hosts` (defaults to `~/.ssh/known_hosts` when `None`).
    pub known_hosts_path: Option<PathBuf>,
    pub term: String,
    pub initial_cols: u16,
    pub initial_rows: u16,
    pub initial_pixel_w: u16,
    pub initial_pixel_h: u16,
    pub window_size: u32,
    pub channel_buffer_size: usize,
    pub keepalive_interval: Option<Duration>,
    /// Maximum unanswered KeepAlive probes before `russh` closes the **Transport Session**.
    pub keepalive_max: usize,
    /// Automatic exponential-backoff reconnect policy for established **Transport Sessions**.
    pub reconnect_policy: ReconnectPolicy,
    /// Optional `tmux` session name to automatically attach on newly opened and reconnected PTY channels.
    pub auto_tmux_session: Option<String>,
    /// Opt-in `tmux -CC` control-mode attach that maps remote `tmux` windows/panes into native
    /// Vard **Tabs**/**Panes** (defaults to `false` for normal PTY sessions).
    pub tmux_control_mode: bool,
    /// Optional initial working directory (from a saved Workspace Preset) to enter on shell start.
    pub initial_dir: Option<String>,
    /// Whether to request OpenSSH SSH Agent forwarding (`auth-agent-req@openssh.com`) and proxy
    /// server-opened `auth-agent@openssh.com` channels to `forward_agent_connector`.
    /// Defaults to `false` for least-privilege security.
    pub forward_agent: bool,
    /// Local SSH Agent connector used when `forward_agent` is enabled (defaults to
    /// [`AgentConnector::System`]).
    pub forward_agent_connector: AgentConnector,
    /// Whether remote forwarded-agent signing requests require interactive user confirmation
    /// (`ssh-add -c` style). Defaults to `true` for zero-trust safety.
    pub forward_agent_confirm: bool,
    /// Bounded timeout waiting for interactive forwarded-agent sign confirmation before failing
    /// closed with `SSH_AGENT_FAILURE`.
    pub forward_agent_confirm_timeout: Duration,
    /// Optional outbound HTTP `CONNECT` / SOCKS5 proxy or `ProxyCommand` for the outermost
    /// transport connection (or first hop in a `ProxyJump` **Jump Chain**).
    pub proxy: Option<ProxyConfig>,
}

impl fmt::Debug for SshConnectConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SshConnectConfig")
            .field("host_id", &self.host_id)
            .field("host", &self.host)
            .field("port", &self.port)
            .field("user", &self.user)
            .field("auth", &self.auth)
            .field("jump_chain", &self.jump_chain)
            .field("second_factor", &self.second_factor)
            .field("known_hosts_path", &self.known_hosts_path)
            .field("term", &self.term)
            .field("initial_cols", &self.initial_cols)
            .field("initial_rows", &self.initial_rows)
            .field("initial_pixel_w", &self.initial_pixel_w)
            .field("initial_pixel_h", &self.initial_pixel_h)
            .field("window_size", &self.window_size)
            .field("channel_buffer_size", &self.channel_buffer_size)
            .field("keepalive_interval", &self.keepalive_interval)
            .field("keepalive_max", &self.keepalive_max)
            .field("reconnect_policy", &self.reconnect_policy)
            .field("auto_tmux_session", &self.auto_tmux_session)
            .field("tmux_control_mode", &self.tmux_control_mode)
            .field("forward_agent", &self.forward_agent)
            .field("forward_agent_connector", &self.forward_agent_connector)
            .field("forward_agent_confirm", &self.forward_agent_confirm)
            .field(
                "forward_agent_confirm_timeout",
                &self.forward_agent_confirm_timeout,
            )
            .field("proxy", &self.proxy)
            .finish()
    }
}

impl SshConnectConfig {
    pub fn new(
        host_id: HostId,
        host: impl Into<String>,
        port: u16,
        user: impl Into<String>,
        auth: SshAuthMethod,
    ) -> Self {
        Self {
            host_id,
            host: host.into(),
            port,
            user: user.into(),
            auth,
            jump_chain: Vec::new(),
            second_factor: None,
            known_hosts_path: None,
            term: "xterm-256color".to_owned(),
            initial_cols: 80,
            initial_rows: 24,
            initial_pixel_w: 0,
            initial_pixel_h: 0,
            window_size: DEFAULT_SSH_WINDOW_SIZE,
            channel_buffer_size: DEFAULT_SSH_CHANNEL_BUFFER_SIZE,
            keepalive_interval: Some(DEFAULT_KEEPALIVE_INTERVAL),
            keepalive_max: DEFAULT_KEEPALIVE_MAX,
            reconnect_policy: ReconnectPolicy::default(),
            auto_tmux_session: None,
            tmux_control_mode: false,
            initial_dir: None,
            forward_agent: false,
            forward_agent_connector: AgentConnector::System,
            forward_agent_confirm: true,
            forward_agent_confirm_timeout: crate::agent_proxy::DEFAULT_AGENT_SIGN_CONFIRM_TIMEOUT,
            proxy: None,
        }
    }

    /// Computes the canonical `TransportKey` indexing this endpoint and **Jump Chain** in `SessionPool`.
    pub fn transport_key(&self) -> TransportKey {
        TransportKey {
            host_id: self.host_id,
            user: self.user.clone(),
            host: self.host.clone(),
            port: self.port,
            jump_chain: self.jump_chain.iter().map(|hop| hop.host_id).collect(),
        }
    }

    /// Returns the ordered effective `(host_id, user, host, port)` endpoints of every intermediate
    /// bastion in `jump_chain` so `SessionPool` never reuses a stale tunneled session if a Vault
    /// bastion's endpoint changes while keeping the same `HostId`.
    pub fn jump_endpoints(&self) -> Vec<(HostId, String, String, u16)> {
        self.jump_chain
            .iter()
            .map(|hop| (hop.host_id, hop.user.clone(), hop.host.clone(), hop.port))
            .collect()
    }
}

/// Non-blocking lifecycle events emitted from the Tokio SSH task to UI `Ingest`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SshEvent {
    StateChanged {
        host_id: HostId,
        state: TransportSessionState,
    },
    Error {
        host_id: HostId,
        message: String,
    },
    ChannelOpened {
        host_id: HostId,
        pane_id: Option<PaneId>,
    },
    ChannelClosed {
        host_id: HostId,
        pane_id: Option<PaneId>,
        exit_status: Option<u32>,
    },
    /// Emitted once a previously dropped pooled **Transport Session** has been re-authenticated
    /// and installed back into [`SessionPool`](crate::SessionPool), signalling Tier-4 recovery
    /// orchestration to rebuild PTY **Channels**, **Tunnels**, SFTP, and lightweight Metrics.
    TransportReconnected {
        host_id: HostId,
        transport_key: TransportKey,
        session_id: SessionId,
        attempts: u32,
    },
}

pub(crate) struct AbortOnDrop(pub(crate) JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Owns the running Tokio SSH session task; dropping or aborting cancels any in-flight handshake
/// or active PTY stream cleanly without leaking tasks.
pub struct SshSessionHandle {
    task: Option<JoinHandle<()>>,
}

impl SshSessionHandle {
    /// Immediately cancels the SSH session task (aborting handshakes or closing the PTY channel).
    pub fn abort(&mut self) {
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }

    /// Returns `true` if the underlying session task has finished.
    pub fn is_finished(&self) -> bool {
        self.task.as_ref().is_none_or(JoinHandle::is_finished)
    }
}

impl Drop for SshSessionHandle {
    fn drop(&mut self) {
        self.abort();
    }
}

/// All bounded channels bridging one SSH2 PTY session with a VT Worker and UI `Ingest`.
pub struct SshSessionChannels {
    pub handle: SshSessionHandle,
    /// Bounded (`64 x 16 KiB`) PTY byte stream toward the Pane's VT Worker.
    pub rx_pty_output: mpsc::Receiver<Bytes>,
    /// Bounded PTY outbound input/resize/signal channel (UI thread MUST only use `try_send`).
    pub tx_pty_input: mpsc::Sender<PtyOutbound>,
    /// Interactive handshake challenges (`known_hosts` TOFU/mismatch, passphrase, keyboard-interactive).
    pub rx_auth_challenges: mpsc::Receiver<AuthChallenge>,
    /// Session lifecycle and error events for UI `Ingest`.
    pub rx_events: mpsc::Receiver<SshEvent>,
}

/// Spawns a real `russh` SSH2 PTY session on `rt`, invoking `wake` whenever an `AuthChallenge` or
/// `SshEvent` is published so the UI thread processes it without polling latency.
pub fn spawn_ssh_session<W>(
    rt: &tokio::runtime::Handle,
    config: SshConnectConfig,
    wake: W,
) -> SshSessionChannels
where
    W: Fn() + Send + Sync + 'static,
{
    let (tx_pty_output, rx_pty_output) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_pty_input, rx_pty_input) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
    let (tx_auth_challenges, rx_auth_challenges) = mpsc::channel(AUTH_CHALLENGE_QUEUE_CAPACITY);
    let (tx_events, rx_events) = mpsc::channel(SSH_EVENT_QUEUE_CAPACITY);
    let wake: Arc<dyn Fn() + Send + Sync> = Arc::new(wake);

    let task = rt.spawn(async move {
        run_ssh_session(
            config,
            tx_pty_output,
            rx_pty_input,
            tx_auth_challenges,
            tx_events,
            wake,
        )
        .await;
    });

    SshSessionChannels {
        handle: SshSessionHandle { task: Some(task) },
        rx_pty_output,
        tx_pty_input,
        rx_auth_challenges,
        rx_events,
    }
}

pub(crate) async fn emit_event(
    tx_events: &mpsc::Sender<SshEvent>,
    wake: &Arc<dyn Fn() + Send + Sync>,
    event: SshEvent,
) {
    let _ = tx_events.send(event).await;
    wake();
}

pub(crate) fn build_russh_client_config(
    window_size: u32,
    channel_buffer_size: usize,
    keepalive_interval: Option<Duration>,
    keepalive_max: usize,
) -> Arc<client::Config> {
    Arc::new(client::Config {
        window_size,
        maximum_packet_size: PTY_OUTPUT_CHUNK_MAX_BYTES as u32,
        channel_buffer_size: channel_buffer_size.max(1),
        keepalive_interval,
        keepalive_max,
        nodelay: true,
        ..Default::default()
    })
}

pub(crate) fn resolve_known_hosts_path(
    override_path: Option<&PathBuf>,
) -> Result<PathBuf, SshError> {
    match override_path {
        Some(path) => Ok(path.clone()),
        None => default_known_hosts_path().ok_or(SshError::NoKnownHostsPath),
    }
}

/// Validates that `jump_chain` contains no duplicate hops and never cycles back to `dest_host_id`.
pub(crate) fn validate_jump_chain(
    dest_host_id: HostId,
    jump_chain: &[JumpHopConfig],
) -> Result<(), SshError> {
    let mut seen = std::collections::HashSet::with_capacity(jump_chain.len() + 1);
    seen.insert(dest_host_id);
    for hop in jump_chain {
        if !seen.insert(hop.host_id) {
            return Err(SshError::InvalidJumpChain(format!(
                "cycle or duplicate bastion HostId({}) detected in Jump Chain",
                hop.host_id.0
            )));
        }
    }
    Ok(())
}

pub(crate) fn initial_shell_command(
    initial_dir: Option<&str>,
    auto_tmux_session: Option<&str>,
    tmux_control_mode: bool,
) -> Option<String> {
    crate::reconnect::build_initial_shell_command_with_tmux_control(
        initial_dir,
        auto_tmux_session,
        tmux_control_mode,
    )
}

/// Notification context passed to `run_pty_channel_io` to emit `SshEvent::ChannelOpened`
/// once `request_pty` and `request_shell` succeed.
pub(crate) struct ChannelOpenedNotifier<'a> {
    pub(crate) tx_events: &'a mpsc::Sender<SshEvent>,
    pub(crate) wake: &'a Arc<dyn Fn() + Send + Sync>,
    pub(crate) host_id: HostId,
    pub(crate) pane_id: Option<PaneId>,
}

/// Opens a PTY + shell on `channel` and runs the bounded `64 x 16 KiB` reader + abort-on-drop
/// writer loop until the channel closes or the local VT receiver is dropped.
///
/// If `on_opened` is provided, it is emitted as `SshEvent::ChannelOpened` immediately after
/// `request_pty` and `request_shell` succeed.
///
/// Never disconnects the underlying `Transport Session`, so callers can safely multiplex multiple
/// PTY **Channels** over one pooled `russh::client::Handle`.
pub(crate) async fn run_pty_channel_io(
    channel: russh::Channel<client::Msg>,
    pty: &PtyChannelConfig,
    tx_pty_output: mpsc::Sender<Bytes>,
    mut rx_pty_input: mpsc::Receiver<PtyOutbound>,
    on_opened: Option<ChannelOpenedNotifier<'_>>,
    pre_banner: Option<Bytes>,
    initial_command: Option<String>,
) -> Result<Option<u32>, SshError> {
    let (mut read_half, write_half) = channel.split();

    if let Some(banner) = pre_banner
        && !banner.is_empty()
        && tx_pty_output.send(banner).await.is_err()
    {
        return Ok(None);
    }

    write_half
        .request_pty(
            true,
            &pty.term,
            u32::from(pty.cols.max(1)),
            u32::from(pty.rows.max(1)),
            u32::from(pty.pixel_w),
            u32::from(pty.pixel_h),
            &[],
        )
        .await?;
    if pty.forward_agent {
        write_half.agent_forward(true).await?;
    }
    write_half.request_shell(true).await?;

    if let Some(cmd) = initial_command
        && !cmd.is_empty()
    {
        write_half.data_bytes(Bytes::from(cmd)).await?;
    }

    if let Some(notifier) = on_opened {
        emit_event(
            notifier.tx_events,
            notifier.wake,
            SshEvent::ChannelOpened {
                host_id: notifier.host_id,
                pane_id: notifier.pane_id,
            },
        )
        .await;
    }

    let writer_guard = AbortOnDrop(tokio::spawn(async move {
        while let Some(outbound) = rx_pty_input.recv().await {
            let res = match outbound {
                PtyOutbound::Bytes(bytes) => write_half.data_bytes(bytes).await,
                PtyOutbound::Resize {
                    cols,
                    rows,
                    pixel_w,
                    pixel_h,
                } => {
                    write_half
                        .window_change(
                            u32::from(cols.max(1)),
                            u32::from(rows.max(1)),
                            u32::from(pixel_w),
                            u32::from(pixel_h),
                        )
                        .await
                }
                PtyOutbound::Signal(sig) => write_half.signal(map_pty_signal(sig)).await,
            };
            if res.is_err() {
                break;
            }
        }
        let _ = write_half.eof().await;
        let _ = write_half.close().await;
    }));

    // Bounded reader loop (Red Line #3):
    // Splits any incoming payload into <= 16 KiB chunks and awaits `tx_pty_output.send(chunk)`.
    // When the 64-slot channel fills, this loop suspends before calling `read_half.wait()` again,
    // filling russh's bounded `channel_buffer_size` and halting SSH2 `WINDOW_ADJUST` updates.
    let mut exit_status = None;
    while let Some(msg) = read_half.wait().await {
        match msg {
            ChannelMsg::Data { mut data } | ChannelMsg::ExtendedData { mut data, .. } => {
                while !data.is_empty() {
                    let chunk_len = data.len().min(PTY_OUTPUT_CHUNK_MAX_BYTES);
                    let chunk = data.split_to(chunk_len);
                    if tx_pty_output.send(chunk).await.is_err() {
                        drop(writer_guard);
                        return Ok(exit_status);
                    }
                }
            }
            ChannelMsg::ExitStatus { exit_status: code } => {
                exit_status = Some(code);
            }
            ChannelMsg::Eof | ChannelMsg::Close => break,
            _ => {}
        }
    }

    drop(writer_guard);
    Ok(exit_status)
}

pub(crate) async fn request_challenge(
    host_id: HostId,
    kind: AuthChallengeKind,
    tx_challenges: &mpsc::Sender<AuthChallenge>,
    wake: &Arc<dyn Fn() + Send + Sync>,
) -> Result<AuthResponse, SshError> {
    let (reply_tx, reply_rx) = oneshot::channel();
    let challenge = AuthChallenge {
        id: ChallengeId(NEXT_CHALLENGE_ID.fetch_add(1, Ordering::Relaxed)),
        host_id,
        kind,
        reply: reply_tx,
    };
    tx_challenges
        .send(challenge)
        .await
        .map_err(|_| SshError::HandshakeCancelled)?;
    wake();
    reply_rx.await.map_err(|_| SshError::HandshakeCancelled)
}

const FORWARDED_TCPIP_QUEUE_CAPACITY: usize = 64;

/// An incoming SSH2 `"forwarded-tcpip"` **Channel** opened by the server for an active `-R`
/// remote **Tunnel**.
pub struct ForwardedTcpipChannel {
    pub channel: russh::Channel<client::Msg>,
    pub connected_address: String,
    pub connected_port: u16,
    pub originator_address: String,
    pub originator_port: u16,
}

/// Per-**Transport Session** bounded routing table dispatching server-initiated
/// `"forwarded-tcpip"` channels to their registered `-R` **Tunnel** acceptor loops.
#[derive(Default)]
pub(crate) struct ForwardedTcpipRegistry {
    routes: SyncMutex<HashMap<(String, u16), mpsc::Sender<ForwardedTcpipChannel>>>,
}

impl ForwardedTcpipRegistry {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    pub(crate) fn register(
        &self,
        bind_addr: &str,
        bind_port: u16,
    ) -> mpsc::Receiver<ForwardedTcpipChannel> {
        let (tx, rx) = mpsc::channel(FORWARDED_TCPIP_QUEUE_CAPACITY);
        self.routes
            .lock()
            .insert((bind_addr.to_owned(), bind_port), tx);
        rx
    }

    pub(crate) fn unregister(&self, bind_addr: &str, bind_port: u16) {
        self.routes
            .lock()
            .remove(&(bind_addr.to_owned(), bind_port));
    }

    pub(crate) fn lookup(
        &self,
        connected_address: &str,
        connected_port: u16,
    ) -> Option<mpsc::Sender<ForwardedTcpipChannel>> {
        let routes = self.routes.lock();
        if let Some(tx) = routes.get(&(connected_address.to_owned(), connected_port)) {
            return Some(tx.clone());
        }
        // Fallback for servers that report normalized wildcard/loopback bind addresses
        // (e.g. client requested "" / "0.0.0.0" / "localhost", server reports "127.0.0.1").
        let mut port_matches = routes.iter().filter(|((addr, port), _)| {
            *port == connected_port
                && (addr.is_empty()
                    || addr == "0.0.0.0"
                    || addr == "::"
                    || addr.eq_ignore_ascii_case("localhost")
                    || connected_address.is_empty()
                    || connected_address == "0.0.0.0"
                    || connected_address == "::"
                    || connected_address == "127.0.0.1"
                    || connected_address == "::1"
                    || connected_address.eq_ignore_ascii_case("localhost"))
        });
        let first = port_matches.next().map(|(_, tx)| tx.clone());
        if first.is_some() {
            return first;
        }
        // Last resort: unique listener registered on `connected_port`.
        let mut by_port = routes
            .iter()
            .filter(|((_, port), _)| *port == connected_port);
        let candidate = by_port.next().map(|(_, tx)| tx.clone())?;
        if by_port.next().is_none() {
            Some(candidate)
        } else {
            None
        }
    }
}

pub(crate) struct VardClientHandler {
    pub(crate) host_id: HostId,
    pub(crate) host: String,
    pub(crate) port: u16,
    pub(crate) known_hosts_path: PathBuf,
    pub(crate) tx_challenges: mpsc::Sender<AuthChallenge>,
    pub(crate) wake: Arc<dyn Fn() + Send + Sync>,
    pub(crate) forwarded_tcpip: Arc<ForwardedTcpipRegistry>,
    pub(crate) tx_disconnect: Option<oneshot::Sender<DisconnectNotice>>,
    pub(crate) forward_agent: bool,
    pub(crate) forward_agent_connector: AgentConnector,
    pub(crate) forward_agent_confirm: bool,
    pub(crate) forward_agent_confirm_timeout: Duration,
    pub(crate) agent_forward_approvals: Arc<SyncMutex<HashSet<Vec<u8>>>>,
    pub(crate) agent_forward_cancel: tokio::sync::watch::Sender<bool>,
}

impl Drop for VardClientHandler {
    fn drop(&mut self) {
        let _ = self.agent_forward_cancel.send(true);
        if let Some(tx) = self.tx_disconnect.take() {
            let _ = tx.send(DisconnectNotice::transport_closed());
        }
    }
}

pub(crate) async fn wait_for_agent_forward_cancel(
    cancel_rx: &mut tokio::sync::watch::Receiver<bool>,
) {
    if *cancel_rx.borrow() {
        return;
    }
    while cancel_rx.changed().await.is_ok() {
        if *cancel_rx.borrow() {
            return;
        }
    }
}

impl client::Handler for VardClientHandler {
    type Error = SshError;

    async fn check_server_key(
        &mut self,
        server_public_key: &PublicKeyOrCertificate,
    ) -> Result<bool, Self::Error> {
        let pubkey = server_public_key.public_key();
        let host = self.host.clone();
        let port = self.port;
        let path = self.known_hosts_path.clone();
        let pk_for_check = pubkey.clone();

        let status = tokio::task::spawn_blocking(move || {
            check_known_host(&host, port, &pk_for_check, &path)
        })
        .await
        .map_err(|e| SshError::Io(std::io::Error::other(e.to_string())))??;

        match status {
            KnownHostStatus::Match => Ok(true),
            KnownHostStatus::Unknown { fingerprint } => {
                let response = request_challenge(
                    self.host_id,
                    AuthChallengeKind::HostKeyTofu { fingerprint },
                    &self.tx_challenges,
                    &self.wake,
                )
                .await?;

                match response {
                    AuthResponse::Accept => {
                        let host = self.host.clone();
                        let path = self.known_hosts_path.clone();
                        tokio::task::spawn_blocking(move || {
                            append_known_host(&host, port, &pubkey, &path)
                        })
                        .await
                        .map_err(|e| SshError::Io(std::io::Error::other(e.to_string())))??;
                        Ok(true)
                    }
                    AuthResponse::Reject
                    | AuthResponse::Secret(_)
                    | AuthResponse::ConfirmHostKeyOverride
                    | AuthResponse::ApproveSession => Err(SshError::HostKeyRejected),
                }
            }
            KnownHostStatus::Revoked { fingerprint, .. } => {
                Err(SshError::HostKeyRevoked { fingerprint })
            }
            KnownHostStatus::Mismatch {
                expected,
                actual,
                line: _,
            } => {
                let response = request_challenge(
                    self.host_id,
                    AuthChallengeKind::HostKeyMismatch {
                        expected: expected.clone(),
                        actual: actual.clone(),
                    },
                    &self.tx_challenges,
                    &self.wake,
                )
                .await?;

                match response {
                    // Only an explicit second-step override may replace a mismatched host key.
                    AuthResponse::ConfirmHostKeyOverride => {
                        let host = self.host.clone();
                        let path = self.known_hosts_path.clone();
                        tokio::task::spawn_blocking(move || {
                            replace_known_host(&host, port, &pubkey, &path)
                        })
                        .await
                        .map_err(|e| SshError::Io(std::io::Error::other(e.to_string())))??;
                        Ok(true)
                    }
                    AuthResponse::Accept
                    | AuthResponse::Reject
                    | AuthResponse::Secret(_)
                    | AuthResponse::ApproveSession => {
                        Err(SshError::HostKeyMismatch { expected, actual })
                    }
                }
            }
        }
    }

    async fn server_channel_open_forwarded_tcpip(
        &mut self,
        channel: russh::Channel<client::Msg>,
        connected_address: &str,
        connected_port: u32,
        originator_address: &str,
        originator_port: u32,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        let Ok(connected_port_u16) = u16::try_from(connected_port) else {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        let Some(tx) = self
            .forwarded_tcpip
            .lookup(connected_address, connected_port_u16)
        else {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        };
        match tx.try_reserve() {
            Ok(permit) => {
                reply.accept().await;
                permit.send(ForwardedTcpipChannel {
                    channel,
                    connected_address: connected_address.to_owned(),
                    connected_port: connected_port_u16,
                    originator_address: originator_address.to_owned(),
                    originator_port: u16::try_from(originator_port).unwrap_or(0),
                });
            }
            Err(mpsc::error::TrySendError::Full(())) => {
                reply
                    .reject(russh::ChannelOpenFailure::ResourceShortage)
                    .await;
            }
            Err(mpsc::error::TrySendError::Closed(())) => {
                reply
                    .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                    .await;
            }
        }
        Ok(())
    }

    async fn server_channel_open_agent_forward(
        &mut self,
        channel: russh::Channel<client::Msg>,
        reply: client::ChannelOpenHandle,
        _session: &mut client::Session,
    ) -> Result<(), Self::Error> {
        if !self.forward_agent {
            reply
                .reject(russh::ChannelOpenFailure::AdministrativelyProhibited)
                .await;
            return Ok(());
        }
        let Ok(agent) = connect_agent(&self.forward_agent_connector).await else {
            reply.reject(russh::ChannelOpenFailure::ConnectFailed).await;
            return Ok(());
        };
        reply.accept().await;
        let mut agent_stream = agent.into_inner();
        let mut channel_stream = channel.into_stream();
        let mut cancel_rx = self.agent_forward_cancel.subscribe();
        let ctx = crate::agent_proxy::AgentProxyContext {
            host_id: self.host_id,
            tx_challenges: self.tx_challenges.clone(),
            wake: Arc::clone(&self.wake),
            confirm: self.forward_agent_confirm,
            timeout: self.forward_agent_confirm_timeout,
            approvals: Arc::clone(&self.agent_forward_approvals),
        };
        tokio::spawn(async move {
            let _ = crate::agent_proxy::run_agent_proxy(
                &mut channel_stream,
                &mut agent_stream,
                &mut cancel_rx,
                &ctx,
            )
            .await;
        });
        Ok(())
    }

    async fn disconnected(
        &mut self,
        reason: client::DisconnectReason<Self::Error>,
    ) -> Result<(), Self::Error> {
        let _ = self.agent_forward_cancel.send(true);
        let notice = match &reason {
            client::DisconnectReason::ReceivedDisconnect(info) => DisconnectNotice {
                reason: if info.message.is_empty() {
                    format!("remote host disconnected ({:?})", info.reason_code)
                } else {
                    format!("remote host disconnected: {}", info.message)
                },
                is_keepalive_timeout: false,
            },
            client::DisconnectReason::Error(err) => {
                let is_keepalive_timeout =
                    matches!(err, SshError::Protocol(russh::Error::KeepaliveTimeout));
                let msg = if is_keepalive_timeout {
                    "SSH keepalive timeout".to_owned()
                } else {
                    format!("SSH transport disconnected: {err}")
                };
                DisconnectNotice {
                    reason: msg,
                    is_keepalive_timeout,
                }
            }
        };
        if let Some(tx) = self.tx_disconnect.take() {
            let _ = tx.send(notice);
        }
        match reason {
            client::DisconnectReason::ReceivedDisconnect(_) => Ok(()),
            client::DisconnectReason::Error(e) => Err(e),
        }
    }
}

async fn run_ssh_session(
    config: SshConnectConfig,
    tx_pty_output: mpsc::Sender<Bytes>,
    rx_pty_input: mpsc::Receiver<PtyOutbound>,
    tx_challenges: mpsc::Sender<AuthChallenge>,
    tx_events: mpsc::Sender<SshEvent>,
    wake: Arc<dyn Fn() + Send + Sync>,
) {
    let host_id = config.host_id;
    emit_event(
        &tx_events,
        &wake,
        SshEvent::StateChanged {
            host_id,
            state: TransportSessionState::Connecting,
        },
    )
    .await;

    let result = run_ssh_session_inner(
        &config,
        tx_pty_output,
        rx_pty_input,
        &tx_challenges,
        &tx_events,
        &wake,
    )
    .await;

    if let Err(err) = result {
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

    emit_event(
        &tx_events,
        &wake,
        SshEvent::StateChanged {
            host_id,
            state: TransportSessionState::Disconnected,
        },
    )
    .await;
}

async fn run_ssh_session_inner(
    config: &SshConnectConfig,
    tx_pty_output: mpsc::Sender<Bytes>,
    rx_pty_input: mpsc::Receiver<PtyOutbound>,
    tx_challenges: &mpsc::Sender<AuthChallenge>,
    tx_events: &mpsc::Sender<SshEvent>,
    wake: &Arc<dyn Fn() + Send + Sync>,
) -> Result<(), SshError> {
    validate_jump_chain(config.host_id, &config.jump_chain)?;

    // Establish any intermediate bastion hops in order (each verified against `known_hosts` and
    // authenticated via `AuthChallenge`), keeping their handles alive while nested streams run.
    let mut hop_handles: Vec<client::Handle<VardClientHandler>> =
        Vec::with_capacity(config.jump_chain.len());

    for hop in &config.jump_chain {
        let hop_kh = resolve_known_hosts_path(
            hop.known_hosts_path
                .as_ref()
                .or(config.known_hosts_path.as_ref()),
        )?;
        let hop_russh_cfg = build_russh_client_config(
            hop.window_size,
            hop.channel_buffer_size,
            hop.keepalive_interval,
            hop.keepalive_max,
        );
        let hop_handler = VardClientHandler {
            host_id: hop.host_id,
            host: hop.host.clone(),
            port: hop.port,
            known_hosts_path: hop_kh,
            tx_challenges: tx_challenges.clone(),
            wake: Arc::clone(wake),
            forwarded_tcpip: Arc::new(ForwardedTcpipRegistry::new()),
            tx_disconnect: None,
            forward_agent: false,
            forward_agent_connector: AgentConnector::System,
            forward_agent_confirm: true,
            forward_agent_confirm_timeout: crate::agent_proxy::DEFAULT_AGENT_SIGN_CONFIRM_TIMEOUT,
            agent_forward_approvals: Arc::new(SyncMutex::new(HashSet::new())),
            agent_forward_cancel: tokio::sync::watch::channel(false).0,
        };

        let mut hop_handle = if let Some(prev) = hop_handles.last() {
            let tunnel = prev
                .channel_open_direct_tcpip(&hop.host, u32::from(hop.port), "127.0.0.1", 0)
                .await?;
            client::connect_stream(hop_russh_cfg, tunnel.into_stream(), hop_handler).await?
        } else {
            let outer_proxy = hop.proxy.as_ref().or(config.proxy.as_ref());
            let stream =
                connect_outer_transport(outer_proxy, &hop.host, hop.port, &hop.user).await?;
            client::connect_stream(hop_russh_cfg, stream, hop_handler).await?
        };

        if let Err(err) = authenticate_credentials(
            &mut hop_handle,
            hop.host_id,
            &hop.user,
            &hop.auth,
            hop.second_factor.as_ref(),
            tx_challenges,
            wake,
        )
        .await
        {
            let _ = hop_handle
                .disconnect(Disconnect::AuthCancelledByUser, "", "en")
                .await;
            disconnect_chain_handles(hop_handles).await;
            return Err(err);
        }
        hop_handles.push(hop_handle);
    }

    let known_hosts_path = resolve_known_hosts_path(config.known_hosts_path.as_ref())?;
    let russh_cfg = build_russh_client_config(
        config.window_size,
        config.channel_buffer_size,
        config.keepalive_interval,
        config.keepalive_max,
    );
    let handler = VardClientHandler {
        host_id: config.host_id,
        host: config.host.clone(),
        port: config.port,
        known_hosts_path,
        tx_challenges: tx_challenges.clone(),
        wake: Arc::clone(wake),
        forwarded_tcpip: Arc::new(ForwardedTcpipRegistry::new()),
        tx_disconnect: None,
        forward_agent: config.forward_agent,
        forward_agent_connector: config.forward_agent_connector.clone(),
        forward_agent_confirm: config.forward_agent_confirm,
        forward_agent_confirm_timeout: config.forward_agent_confirm_timeout,
        agent_forward_approvals: Arc::new(SyncMutex::new(HashSet::new())),
        agent_forward_cancel: tokio::sync::watch::channel(false).0,
    };

    let mut handle = match if let Some(last_hop) = hop_handles.last() {
        let tunnel = last_hop
            .channel_open_direct_tcpip(&config.host, u32::from(config.port), "127.0.0.1", 0)
            .await;
        match tunnel {
            Ok(ch) => client::connect_stream(russh_cfg, ch.into_stream(), handler).await,
            Err(err) => Err(SshError::Protocol(err)),
        }
    } else {
        match connect_outer_transport(
            config.proxy.as_ref(),
            &config.host,
            config.port,
            &config.user,
        )
        .await
        {
            Ok(stream) => client::connect_stream(russh_cfg, stream, handler).await,
            Err(err) => Err(err),
        }
    } {
        Ok(h) => h,
        Err(err) => {
            disconnect_chain_handles(hop_handles).await;
            return Err(err);
        }
    };

    let auth_res = authenticate(&mut handle, config, tx_challenges, wake).await;
    if let Err(err) = auth_res {
        let _ = handle
            .disconnect(Disconnect::AuthCancelledByUser, "", "en")
            .await;
        disconnect_chain_handles(hop_handles).await;
        return Err(err);
    }

    let channel = handle.channel_open_session().await?;

    emit_event(
        tx_events,
        wake,
        SshEvent::StateChanged {
            host_id: config.host_id,
            state: TransportSessionState::Connected,
        },
    )
    .await;

    let pty = PtyChannelConfig::from_connect_config(config);
    let initial_command = initial_shell_command(
        config.initial_dir.as_deref(),
        config.auto_tmux_session.as_deref(),
        config.tmux_control_mode,
    );
    let exit_status = run_pty_channel_io(
        channel,
        &pty,
        tx_pty_output,
        rx_pty_input,
        None,
        None,
        initial_command,
    )
    .await?;

    let _ = handle
        .disconnect(Disconnect::ByApplication, "session ended", "en")
        .await;
    disconnect_chain_handles(hop_handles).await;

    emit_event(
        tx_events,
        wake,
        SshEvent::ChannelClosed {
            host_id: config.host_id,
            pane_id: None,
            exit_status,
        },
    )
    .await;

    Ok(())
}

async fn disconnect_chain_handles(handles: Vec<client::Handle<VardClientHandler>>) {
    for h in handles.into_iter().rev() {
        let _ = h
            .disconnect(Disconnect::ByApplication, "jump chain closed", "en")
            .await;
    }
}

async fn authenticate(
    handle: &mut client::Handle<VardClientHandler>,
    config: &SshConnectConfig,
    tx_challenges: &mpsc::Sender<AuthChallenge>,
    wake: &Arc<dyn Fn() + Send + Sync>,
) -> Result<(), SshError> {
    authenticate_credentials(
        handle,
        config.host_id,
        &config.user,
        &config.auth,
        config.second_factor.as_ref(),
        tx_challenges,
        wake,
    )
    .await
}

pub(crate) async fn authenticate_credentials(
    handle: &mut client::Handle<VardClientHandler>,
    host_id: HostId,
    user: &str,
    auth: &SshAuthMethod,
    second_factor: Option<&TotpAuthMode>,
    tx_challenges: &mpsc::Sender<AuthChallenge>,
    wake: &Arc<dyn Fn() + Send + Sync>,
) -> Result<(), SshError> {
    let primary_outcome = match auth {
        SshAuthMethod::Password(password) => {
            let res = handle.authenticate_password(user, password).await?;
            eval_auth_result(res, "password authentication rejected")?
        }
        SshAuthMethod::PasswordPrompt => {
            let answer = request_challenge(
                host_id,
                AuthChallengeKind::KeyboardInteractive {
                    prompt: format!("请输入 {user} 的 SSH 登录密码："),
                },
                tx_challenges,
                wake,
            )
            .await?;
            let password = match answer {
                AuthResponse::Secret(secret) => secret,
                AuthResponse::Reject
                | AuthResponse::Accept
                | AuthResponse::ConfirmHostKeyOverride
                | AuthResponse::ApproveSession => {
                    return Err(SshError::HandshakeCancelled);
                }
            };
            let res = handle.authenticate_password(user, &*password).await?;
            eval_auth_result(res, "password authentication rejected")?
        }
        SshAuthMethod::PrivateKeyPem {
            pem,
            passphrase,
            key_label,
            certificate_openssh,
        } => {
            let key = load_private_key_with_challenge(
                host_id,
                pem,
                passphrase.as_deref(),
                key_label,
                tx_challenges,
                wake,
            )
            .await?;
            let cert = match certificate_openssh.as_deref() {
                Some(raw) => {
                    let (cert, info) = parse_openssh_user_certificate(raw, current_epoch_secs())?;
                    ensure_certificate_currently_valid(&info)?;
                    Some(cert)
                }
                None => None,
            };
            authenticate_private_key(handle, user, key, cert).await?
        }
        SshAuthMethod::PrivateKeyFile {
            path,
            passphrase,
            certificate_path,
        } => {
            let (pem, resolved_cert) =
                load_identity_files(path.clone(), certificate_path.clone()).await?;
            let key_label = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("private key")
                .to_owned();
            let key = load_private_key_with_challenge(
                host_id,
                &pem,
                passphrase.as_deref(),
                &key_label,
                tx_challenges,
                wake,
            )
            .await?;
            authenticate_private_key(handle, user, key, resolved_cert).await?
        }
        SshAuthMethod::Agent(connector) => authenticate_with_agent(handle, user, connector).await?,
        SshAuthMethod::KeyboardInteractive => {
            authenticate_keyboard_interactive(handle, host_id, user, tx_challenges, wake).await?;
            PrimaryAuthOutcome::Complete
        }
        SshAuthMethod::Totp(mode) => {
            authenticate_totp(handle, host_id, user, mode, tx_challenges, wake).await?;
            PrimaryAuthOutcome::Complete
        }
        SshAuthMethod::Fido2(fido_cfg) => {
            if let Some(cert) = fido_cfg.certificate.as_deref() {
                let info = crate::cert::inspect_user_certificate(cert, current_epoch_secs())?;
                ensure_certificate_currently_valid(&info)?;
            }
            let res =
                authenticate_fido2(handle, host_id, user, fido_cfg, tx_challenges, wake).await?;
            eval_auth_result(res, "FIDO2 hardware key authentication rejected")?
        }
        SshAuthMethod::Fido2File {
            path,
            passphrase,
            certificate_path,
            application_override,
            user_verification_required,
            authenticator,
        } => {
            let (pem, resolved_cert) =
                load_identity_files(path.clone(), certificate_path.clone()).await?;
            let key_label = path
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or("sk-key")
                .to_owned();
            let key = load_private_key_with_challenge(
                host_id,
                &pem,
                passphrase.as_deref(),
                &key_label,
                tx_challenges,
                wake,
            )
            .await?;
            let dev: Arc<dyn Fido2Authenticator> = authenticator
                .clone()
                .unwrap_or_else(|| Arc::new(PlatformFido2Authenticator::new()));
            let mut fido_cfg = Fido2AuthConfig::from_sk_private_key(
                &key,
                application_override.as_deref(),
                *user_verification_required,
                dev,
            )?;
            fido_cfg.certificate = resolved_cert.map(Box::new);
            let res =
                authenticate_fido2(handle, host_id, user, &fido_cfg, tx_challenges, wake).await?;
            eval_auth_result(res, "FIDO2 hardware key authentication rejected")?
        }
    };

    match primary_outcome {
        PrimaryAuthOutcome::Complete => Ok(()),
        PrimaryAuthOutcome::PartialSuccess => {
            if let Some(totp_mode) = second_factor {
                authenticate_totp(handle, host_id, user, totp_mode, tx_challenges, wake).await
            } else {
                Err(SshError::AuthenticationFailed(
                    "server requires additional authentication factor".to_owned(),
                ))
            }
        }
    }
}

enum PrimaryAuthOutcome {
    Complete,
    PartialSuccess,
}

fn eval_auth_result(res: AuthResult, err_msg: &str) -> Result<PrimaryAuthOutcome, SshError> {
    match res {
        AuthResult::Success => Ok(PrimaryAuthOutcome::Complete),
        AuthResult::Failure {
            partial_success: true,
            ..
        } => Ok(PrimaryAuthOutcome::PartialSuccess),
        AuthResult::Failure {
            partial_success: false,
            ..
        } => Err(SshError::AuthenticationFailed(err_msg.to_owned())),
    }
}

async fn load_identity_files(
    path: PathBuf,
    explicit: Option<PathBuf>,
) -> Result<(Zeroizing<String>, Option<Certificate>), SshError> {
    tokio::task::spawn_blocking(move || {
        let pem = Zeroizing::new(std::fs::read_to_string(&path)?);
        let certificate = resolve_certificate_path(explicit.as_deref(), Some(&path))
            .map(|p| {
                load_openssh_user_certificate(&p, current_epoch_secs()).and_then(|(cert, info)| {
                    ensure_certificate_currently_valid(&info)?;
                    Ok(cert)
                })
            })
            .transpose()?;
        Ok((pem, certificate))
    })
    .await
    .map_err(|e| SshError::Io(std::io::Error::other(e.to_string())))?
}

async fn load_private_key_with_challenge(
    host_id: HostId,
    pem: &str,
    initial_passphrase: Option<&str>,
    key_label: &str,
    tx_challenges: &mpsc::Sender<AuthChallenge>,
    wake: &Arc<dyn Fn() + Send + Sync>,
) -> Result<PrivateKey, SshError> {
    match decode_secret_key(pem, initial_passphrase) {
        Ok(key) => Ok(key),
        Err(russh::keys::Error::KeyIsEncrypted) => {
            let response = request_challenge(
                host_id,
                AuthChallengeKind::Passphrase {
                    key_label: key_label.to_owned(),
                },
                tx_challenges,
                wake,
            )
            .await?;
            match response {
                AuthResponse::Secret(pass) => Ok(decode_secret_key(pem, Some(pass.as_str()))?),
                AuthResponse::Reject
                | AuthResponse::Accept
                | AuthResponse::ConfirmHostKeyOverride
                | AuthResponse::ApproveSession => Err(SshError::HandshakeCancelled),
            }
        }
        Err(err) => Err(SshError::Key(err)),
    }
}

async fn authenticate_private_key(
    handle: &mut client::Handle<VardClientHandler>,
    user: &str,
    key: PrivateKey,
    certificate: Option<Certificate>,
) -> Result<PrimaryAuthOutcome, SshError> {
    let hash_alg = if key.algorithm().is_rsa() {
        handle.best_supported_rsa_hash().await?.flatten()
    } else {
        None
    };
    if let Some(cert) = certificate {
        if cert.public_key() != key.public_key().key_data() {
            return Err(SshError::AuthenticationFailed(
                "SSH 用户证书中的公钥与当前私钥不匹配，请核对证书路径".to_owned(),
            ));
        }
        let res = handle
            .authenticate_openssh_cert(
                user,
                PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg),
                cert,
            )
            .await?;
        eval_auth_result(res, "SSH certificate authentication rejected")
    } else {
        let res = handle
            .authenticate_publickey(user, PrivateKeyWithHashAlg::new(Arc::new(key), hash_alg))
            .await?;
        eval_auth_result(res, "public key authentication rejected")
    }
}

async fn authenticate_totp(
    handle: &mut client::Handle<VardClientHandler>,
    host_id: HostId,
    user: &str,
    mode: &TotpAuthMode,
    tx_challenges: &mpsc::Sender<AuthChallenge>,
    wake: &Arc<dyn Fn() + Send + Sync>,
) -> Result<(), SshError> {
    let mut step = handle
        .authenticate_keyboard_interactive_start(user, None::<String>)
        .await?;

    loop {
        match step {
            KeyboardInteractiveAuthResponse::Success => return Ok(()),
            KeyboardInteractiveAuthResponse::Failure { .. } => {
                return Err(SshError::AuthenticationFailed(
                    "TOTP verification rejected".to_owned(),
                ));
            }
            KeyboardInteractiveAuthResponse::InfoRequest { prompts, .. } => {
                let mut responses: Vec<Zeroizing<String>> = Vec::with_capacity(prompts.len());
                for _prompt in prompts {
                    let code = match mode {
                        TotpAuthMode::Auto(cfg) => Zeroizing::new(cfg.generate_now()?),
                        TotpAuthMode::Interactive => {
                            let answer = request_challenge(
                                host_id,
                                AuthChallengeKind::Totp,
                                tx_challenges,
                                wake,
                            )
                            .await?;
                            match answer {
                                AuthResponse::Secret(secret) => secret,
                                AuthResponse::Reject
                                | AuthResponse::Accept
                                | AuthResponse::ConfirmHostKeyOverride
                                | AuthResponse::ApproveSession => {
                                    return Err(SshError::HandshakeCancelled);
                                }
                            }
                        }
                    };
                    responses.push(code);
                }
                let wire_responses: Vec<String> = responses
                    .into_iter()
                    .map(|mut secret| std::mem::take(&mut *secret))
                    .collect();
                step = handle
                    .authenticate_keyboard_interactive_respond(wire_responses)
                    .await?;
            }
        }
    }
}

async fn authenticate_keyboard_interactive(
    handle: &mut client::Handle<VardClientHandler>,
    host_id: HostId,
    user: &str,
    tx_challenges: &mpsc::Sender<AuthChallenge>,
    wake: &Arc<dyn Fn() + Send + Sync>,
) -> Result<(), SshError> {
    let mut step = handle
        .authenticate_keyboard_interactive_start(user, None::<String>)
        .await?;

    loop {
        match step {
            KeyboardInteractiveAuthResponse::Success => return Ok(()),
            KeyboardInteractiveAuthResponse::Failure { .. } => {
                return Err(SshError::AuthenticationFailed(
                    "keyboard-interactive authentication rejected".to_owned(),
                ));
            }
            KeyboardInteractiveAuthResponse::InfoRequest {
                name,
                instructions,
                prompts,
            } => {
                let mut responses: Vec<Zeroizing<String>> = Vec::with_capacity(prompts.len());
                for p in prompts {
                    let prompt_text = format_ki_prompt(&name, &instructions, &p.prompt);
                    let answer = request_challenge(
                        host_id,
                        AuthChallengeKind::KeyboardInteractive {
                            prompt: prompt_text,
                        },
                        tx_challenges,
                        wake,
                    )
                    .await?;
                    match answer {
                        AuthResponse::Secret(secret) => responses.push(secret),
                        AuthResponse::Reject
                        | AuthResponse::Accept
                        | AuthResponse::ConfirmHostKeyOverride
                        | AuthResponse::ApproveSession => {
                            return Err(SshError::HandshakeCancelled);
                        }
                    }
                }
                let wire_responses: Vec<String> = responses
                    .into_iter()
                    .map(|mut secret| std::mem::take(&mut *secret))
                    .collect();
                step = handle
                    .authenticate_keyboard_interactive_respond(wire_responses)
                    .await?;
            }
        }
    }
}

fn format_ki_prompt(name: &str, instructions: &str, prompt: &str) -> String {
    let mut parts = Vec::new();
    if !name.trim().is_empty() {
        parts.push(name.trim());
    }
    if !instructions.trim().is_empty() {
        parts.push(instructions.trim());
    }
    if !prompt.trim().is_empty() {
        parts.push(prompt.trim());
    }
    if parts.is_empty() {
        "Verification input:".to_owned()
    } else {
        parts.join("\n")
    }
}

async fn authenticate_with_agent(
    handle: &mut client::Handle<VardClientHandler>,
    user: &str,
    connector: &AgentConnector,
) -> Result<PrimaryAuthOutcome, SshError> {
    let mut agent = connect_agent(connector).await?;
    let identities = agent
        .request_identities()
        .await
        .map_err(|e| SshError::AgentUnavailable(e.to_string()))?;

    if identities.is_empty() {
        return Err(SshError::AuthenticationFailed(
            "SSH agent returned no identities".to_owned(),
        ));
    }

    let rsa_hash = handle.best_supported_rsa_hash().await?.flatten();
    for identity in identities {
        let pubkey = match identity {
            russh::keys::agent::AgentIdentity::PublicKey { key, .. } => key,
            russh::keys::agent::AgentIdentity::Certificate { certificate, .. } => {
                russh::keys::PublicKey::new(certificate.public_key().clone(), "")
            }
        };
        let hash_alg = if pubkey.algorithm().is_rsa() {
            rsa_hash
        } else {
            None
        };
        match handle
            .authenticate_publickey_with(user, pubkey, hash_alg, &mut agent)
            .await
        {
            Ok(AuthResult::Success) => return Ok(PrimaryAuthOutcome::Complete),
            Ok(AuthResult::Failure {
                partial_success: true,
                ..
            }) => return Ok(PrimaryAuthOutcome::PartialSuccess),
            Ok(AuthResult::Failure {
                partial_success: false,
                ..
            }) => continue,
            Err(err) => {
                return Err(SshError::AgentUnavailable(err.to_string()));
            }
        }
    }

    Err(SshError::AuthenticationFailed(
        "no SSH agent identity was accepted by the server".to_owned(),
    ))
}

async fn connect_agent(
    connector: &AgentConnector,
) -> Result<AgentClient<Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>>, SshError>
{
    match connector {
        AgentConnector::Tcp(addr) => {
            let stream = tokio::net::TcpStream::connect(addr)
                .await
                .map_err(|e| SshError::AgentUnavailable(e.to_string()))?;
            Ok(AgentClient::connect(stream).dynamic())
        }
        AgentConnector::System => connect_system_agent().await,
    }
}

#[cfg(unix)]
async fn connect_system_agent()
-> Result<AgentClient<Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>>, SshError> {
    let client = AgentClient::connect_env()
        .await
        .map_err(|e| SshError::AgentUnavailable(e.to_string()))?;
    Ok(client.dynamic())
}

#[cfg(windows)]
async fn connect_system_agent()
-> Result<AgentClient<Box<dyn russh::keys::agent::client::AgentStream + Send + Unpin>>, SshError> {
    if let Ok(pipe) = AgentClient::connect_named_pipe(r"\\.\pipe\openssh-ssh-agent").await {
        return Ok(pipe.dynamic());
    }
    let pageant = AgentClient::connect_pageant()
        .await
        .map_err(|e| SshError::AgentUnavailable(e.to_string()))?;
    Ok(pageant.dynamic())
}

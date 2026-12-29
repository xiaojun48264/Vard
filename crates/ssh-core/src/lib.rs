//! SSH2 transport core (`russh`), `known_hosts` verification, `AuthChallenge` handshake bridge,
//! bounded `64 x 16 KiB` backpressure, and M1 local loopback source.

pub mod agent_proxy;
pub mod cert;
pub mod container_serial;
pub mod error;
pub mod fido2;
pub mod fido2_platform;
pub mod fleet;
pub mod keygen;
pub mod known_hosts;
pub mod local_pty;
pub mod metrics;
pub mod network_recovery;
pub mod pool;
pub mod proxy;
pub mod reconnect;
pub mod session;
pub mod totp;
pub mod tunnel;

use zeroize::Zeroizing;

pub use cert::{
    CERT_EXPIRING_SOON_THRESHOLD_SECS, SshCertificateInfo, current_epoch_secs,
    discover_sibling_cert_path, ensure_certificate_currently_valid, evaluate_cert_validity,
    inspect_certificate_for_identity, load_openssh_user_certificate,
    parse_openssh_user_certificate, resolve_certificate_path,
};
pub use container_serial::{
    ContainerExecConfig, ContainerExecKind, ContainerExecPty, DiscoveredContainerTarget,
    SerialConfig, SerialConsole, SerialDataBits, SerialFlowControl, SerialParity, SerialStopBits,
    build_container_command, discover_docker_containers, discover_kubernetes_pods,
    discover_serial_ports,
};
pub use error::{SshError, localize_ssh_error_message};
pub use fido2::{
    Fido2Assertion, Fido2AuthConfig, Fido2Authenticator, Fido2Pin, Fido2SignRequest,
    SSH_SK_USER_PRESENCE_REQD, SSH_SK_USER_VERIFICATION_REQD, SoftwareSkEd25519Authenticator,
};
pub use fido2_platform::PlatformFido2Authenticator;
pub use fleet::{FleetBatchHandle, FleetBatchRequest, FleetTarget, spawn_fleet_batch};
pub use keygen::{
    DeployKeyOutcome, LocalSshKeyInfo, default_ssh_dir, deploy_public_key_over_transport,
    generate_ed25519_keypair, list_local_ssh_keys, validate_key_filename,
    validate_openssh_public_key,
};
pub use known_hosts::{KnownHostEntry, delete_known_host_line, list_known_hosts};
pub use local_pty::{
    LocalShellConfig, LocalShellPty, default_local_shell_program, spawn_pty_output_tap,
};
pub use metrics::{
    CpuTimes, DEFAULT_METRICS_POLL_INTERVAL, DEFAULT_METRICS_SAMPLE_TIMEOUT,
    MAX_METRICS_EXEC_BYTES, MAX_PROCESS_ROWS, METRICS_EXEC_COMMAND,
    METRICS_SAMPLE_CHANNEL_CAPACITY, MetricsCollector, MetricsPollerConfig, MetricsPollerHandle,
    parse_metrics_output, spawn_metrics_poller,
};
pub use network_recovery::{
    DEFAULT_NETWORK_RECOVERY_POLL_INTERVAL, NETWORK_RECOVERY_CHANNEL_CAPACITY,
    NetworkRecoveryDetector, NetworkRecoveryEvent, NetworkRecoveryEventKind, NetworkRecoveryFeed,
    NetworkRecoveryMonitor, POWER_RESUME_SKEW_THRESHOLD,
};
pub use pool::{
    MultiplexedPtyChannel, MultiplexedPtyHandle, NETWORK_RECOVERY_PROBE_TIMEOUT,
    NetworkRecoveryProbeReport, PendingPooledPty, PooledTransportHandle, PtyChannelConfig,
    SessionPool, SessionPoolFeed, transport_key_for,
};
pub use proxy::{ProxyConfig, ProxySecret, expand_proxy_command_tokens};
pub use reconnect::{
    DEFAULT_INITIAL_BACKOFF, DEFAULT_KEEPALIVE_INTERVAL, DEFAULT_KEEPALIVE_MAX,
    DEFAULT_MAX_BACKOFF, DEFAULT_TMUX_CONTROL_SESSION, ReconnectPolicy,
    build_initial_shell_command_with_tmux_control, build_tmux_attach_command,
    build_tmux_control_attach_command,
};
pub use session::{
    AgentConnector, DEFAULT_SSH_CHANNEL_BUFFER_SIZE, DEFAULT_SSH_WINDOW_SIZE,
    ForwardedTcpipChannel, JumpHopConfig, SshAuthMethod, SshConnectConfig, SshEvent,
    SshSessionChannels, SshSessionHandle, map_pty_signal, spawn_ssh_session,
};
pub use totp::{TotpAlgorithm, TotpAuthMode, TotpConfig, TotpSecret};
pub use tunnel::{TUNNEL_EVENT_CHANNEL_CAPACITY, TunnelManager};

use std::fmt;
use std::thread::{self, JoinHandle};

use app_kernel::{ChallengeId, HostId};
use bytes::Bytes;
use tokio::sync::{mpsc, oneshot};
use vt_core::{PTY_OUTPUT_CHANNEL_CAPACITY, PtyOutbound, PtySignal};

/// Unique key identifying a multiplexed SSH Transport Session.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct TransportKey {
    pub host_id: HostId,
    pub user: String,
    pub host: String,
    pub port: u16,
    pub jump_chain: Vec<HostId>,
}

/// Observable lifecycle state of a Transport Session.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum TransportSessionState {
    #[default]
    Disconnected,
    Connecting,
    Connected,
    Reconnecting {
        attempt: u32,
    },
}

/// Interactive handshake challenge bridged via `oneshot` from `ssh-core` to UI `Ingest`.
#[derive(Debug)]
pub struct AuthChallenge {
    pub id: ChallengeId,
    pub host_id: HostId,
    pub kind: AuthChallengeKind,
    pub reply: oneshot::Sender<AuthResponse>,
}

/// Supported interactive handshake challenge kinds (`docs/architecture.md` §4.4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthChallengeKind {
    HostKeyTofu {
        fingerprint: String,
    },
    HostKeyMismatch {
        expected: String,
        actual: String,
    },
    Passphrase {
        key_label: String,
    },
    KeyboardInteractive {
        prompt: String,
    },
    Totp,
    Fido2Touch {
        device_label: String,
        application: String,
    },
    Fido2Pin {
        device_label: String,
    },
    /// Remote host (via a forwarded SSH Agent **Channel**) requested that Vard sign a payload
    /// using a local agent key. Requires explicit interactive approval (`ssh-add -c` style).
    AgentSignRequest {
        key_fingerprint: String,
        key_comment: Option<String>,
    },
}

/// User response to an `AuthChallenge`.
#[derive(Clone, PartialEq, Eq)]
pub enum AuthResponse {
    /// Accepts a `HostKeyTofu` / `Fido2Touch` challenge, or approves one single
    /// `AgentSignRequest` signature (never accepted for `HostKeyMismatch`).
    Accept,
    /// Rejects the challenge and aborts the handshake safely (or rejects one agent signature).
    Reject,
    /// Supplies a secret (`Passphrase`, `KeyboardInteractive`, or `Totp`) in a zeroizing buffer.
    Secret(Zeroizing<String>),
    /// Explicit second-step override for `HostKeyMismatch`, replacing the conflicting entry in
    /// `known_hosts`.
    ConfirmHostKeyOverride,
    /// Approves all future `AgentSignRequest` signatures for the same key within this
    /// **Transport Session**.
    ApproveSession,
}

impl AuthResponse {
    /// Constructs a zeroizing [`AuthResponse::Secret`] from any string-like value.
    pub fn secret(value: impl Into<String>) -> Self {
        Self::Secret(Zeroizing::new(value.into()))
    }
}

impl fmt::Debug for AuthResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Accept => f.write_str("Accept"),
            Self::Reject => f.write_str("Reject"),
            Self::Secret(_) => f.debug_tuple("Secret").field(&"<redacted>").finish(),
            Self::ConfirmHostKeyOverride => f.write_str("ConfirmHostKeyOverride"),
            Self::ApproveSession => f.write_str("ApproveSession"),
        }
    }
}

/// Local loopback byte producer driving a single Pane's VT Worker over the exact bounded
/// `64 x 16 KiB` channel contract used by `ssh-core` in Milestone 1.
pub struct LocalLoopbackPty {
    thread: Option<JoinHandle<()>>,
}

impl LocalLoopbackPty {
    /// Spawns a local loopback echo worker and returns `(handle, rx_pty_output, tx_pty_input)`.
    pub fn spawn(
        host_label: impl Into<String>,
    ) -> (Self, mpsc::Receiver<Bytes>, mpsc::Sender<PtyOutbound>) {
        let host_label = host_label.into();
        let (tx_pty_output, rx_pty_output) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
        let (tx_pty_input, rx_pty_input) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);

        let handle = thread::Builder::new()
            .name("vard-local-loopback".to_owned())
            .spawn(move || {
                run_loopback(host_label, tx_pty_output, rx_pty_input);
            })
            .expect("failed to spawn local loopback thread");

        (
            Self {
                thread: Some(handle),
            },
            rx_pty_output,
            tx_pty_input,
        )
    }

    pub fn join(mut self) {
        if let Some(handle) = self.thread.take() {
            let _ = handle.join();
        }
    }
}

fn run_loopback(
    host_label: String,
    tx_pty_output: mpsc::Sender<Bytes>,
    mut rx_pty_input: mpsc::Receiver<PtyOutbound>,
) {
    let prompt = format!(
        "\x1b]133;A\x07\x1b[38;2;121;192;255mvard@{host_label}\x1b[0m:\x1b[38;2;165;214;255m~/workspace\x1b[0m$ \x1b]133;B\x07"
    );
    let banner = format!(
        "\x1b]2;~/workspace\x07\
         \x1b]7;file://{host_label}/workspace\x07\
         \x1b[1;38;2;88;166;255mVard Terminal\x1b[0m \x1b[38;2;139;148;158m(M1 local loopback · libghostty-vt 1.1.0)\x1b[0m\r\n\
         \x1b[38;2;63;185;80m●\x1b[0m Connected to \x1b[1m{host_label}\x1b[0m · bounded channel 64x16KiB · Shift+PgUp/PgDn scrollback\r\n\
         \r\n\
         {prompt}"
    );
    if tx_pty_output.blocking_send(Bytes::from(banner)).is_err() {
        return;
    }

    let mut line_buf = String::new();
    while let Some(msg) = rx_pty_input.blocking_recv() {
        match msg {
            PtyOutbound::Bytes(bytes) => {
                // Ignore terminal query replies echoed back (DA1/DSR/OSC replies start with ESC).
                if bytes.starts_with(b"\x1b[?") || bytes.starts_with(b"\x1b]10;") {
                    continue;
                }
                let mut out = Vec::new();
                for &b in &bytes {
                    match b {
                        b'\r' | b'\n' => {
                            let cmd = line_buf.trim().to_owned();
                            line_buf.clear();
                            out.extend_from_slice(b"\r\n");
                            if !cmd.is_empty() {
                                out.extend_from_slice(
                                    format!("\x1b[38;2;139;148;158m[loopback]\x1b[0m {cmd}\r\n")
                                        .as_bytes(),
                                );
                            }
                            out.extend_from_slice(prompt.as_bytes());
                        }
                        0x03 => {
                            line_buf.clear();
                            out.extend_from_slice(b"^C\r\n");
                            out.extend_from_slice(prompt.as_bytes());
                        }
                        0x7f | 0x08 => {
                            if line_buf.pop().is_some() {
                                out.extend_from_slice(b"\x08 \x08");
                            }
                        }
                        0x20..=0x7e => {
                            line_buf.push(b as char);
                            out.push(b);
                        }
                        _ => {}
                    }
                }
                if !out.is_empty() && tx_pty_output.blocking_send(Bytes::from(out)).is_err() {
                    break;
                }
            }
            PtyOutbound::Signal(PtySignal::Int) => {
                line_buf.clear();
                let mut out = b"^C\r\n".to_vec();
                out.extend_from_slice(prompt.as_bytes());
                if tx_pty_output.blocking_send(Bytes::from(out)).is_err() {
                    break;
                }
            }
            PtyOutbound::Resize { .. } | PtyOutbound::Signal(_) => {}
        }
    }
}

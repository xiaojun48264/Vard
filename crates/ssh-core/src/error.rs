//! Typed errors surfaced by `ssh-core`.

use thiserror::Error;

/// Errors returned during SSH2 transport handshake, `known_hosts` verification, authentication,
/// or PTY channel I/O.
#[derive(Debug, Error)]
pub enum SshError {
    #[error("SSH protocol error: {0}")]
    Protocol(#[from] russh::Error),

    #[error("SSH key error: {0}")]
    Key(#[from] russh::keys::Error),

    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("could not resolve default ~/.ssh/known_hosts path")]
    NoKnownHostsPath,

    #[error("server host key rejected by user")]
    HostKeyRejected,

    #[error("host key mismatch (expected {expected}, got {actual})")]
    HostKeyMismatch { expected: String, actual: String },

    #[error("host key is revoked in known_hosts ({fingerprint})")]
    HostKeyRevoked { fingerprint: String },

    #[error("interactive handshake cancelled")]
    HandshakeCancelled,

    #[error("authentication failed: {0}")]
    AuthenticationFailed(String),

    #[error("SSH agent unavailable: {0}")]
    AgentUnavailable(String),

    #[error("invalid TOTP configuration: {0}")]
    InvalidTotpConfig(String),

    #[error("FIDO2 authentication error: {0}")]
    Fido2(String),

    #[error("invalid ProxyJump jump chain: {0}")]
    InvalidJumpChain(String),

    #[error("pooled transport handshake failed: {0}")]
    PoolHandshakeFailed(String),

    #[error("tunnel error: {0}")]
    Tunnel(String),

    #[error("outbound proxy error: {0}")]
    Proxy(String),

    #[error("SSH key management error: {0}")]
    KeyManagement(String),

    #[error("local PTY error: {0}")]
    LocalPty(String),
}

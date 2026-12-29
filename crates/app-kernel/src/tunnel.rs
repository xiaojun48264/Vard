//! Canonical **Tunnel** (`-L` / `-R` / `-D`) domain projections, traffic snapshots, events,
//! and narrow dynamic `&mut dyn TunnelHost` seam (`GLOSSARY.md`, `ADR-0003`).
//!
//! All types in this module are protocol-agnostic (zero `russh` dependency) and support strict
//! `Eq` for deterministic 4-phase tick assertions.

use serde::{Deserialize, Serialize};

use crate::{AppCommand, AppEvent, HostId, VaultHost};

/// Canonical **Tunnel** identifier (`GLOSSARY.md`: Tunnel).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct TunnelId(pub u64);

/// Port-forwarding direction / mode (`-L`, `-R`, or `-D`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TunnelKind {
    /// Local port forwarding (`-L`): local TCP listener -> SSH `direct-tcpip` -> remote target.
    #[default]
    Local,
    /// Remote port forwarding (`-R`): remote `tcpip-forward` -> SSH `forwarded-tcpip` -> local target.
    Remote,
    /// Dynamic SOCKS5 proxy (`-D`): local SOCKS5 listener -> SSH `direct-tcpip` -> requested target.
    Dynamic,
}

impl TunnelKind {
    pub fn flag(self) -> &'static str {
        match self {
            Self::Local => "-L",
            Self::Remote => "-R",
            Self::Dynamic => "-D",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Local => "Local",
            Self::Remote => "Remote",
            Self::Dynamic => "SOCKS5",
        }
    }

    pub fn requires_target(self) -> bool {
        !matches!(self, Self::Dynamic)
    }
}

/// Configured port-forwarding rule attached to a **Host** (`GLOSSARY.md`: Tunnel).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelSpec {
    pub id: TunnelId,
    pub host_id: HostId,
    pub name: String,
    pub kind: TunnelKind,
    pub bind_addr: String,
    pub bind_port: u16,
    /// Destination host for `-L` (remote target) or `-R` (local target); `None` for `-D`.
    pub target_host: Option<String>,
    /// Destination port for `-L` or `-R`; `None` for `-D`.
    pub target_port: Option<u16>,
    pub auto_start: bool,
}

impl TunnelSpec {
    #[allow(clippy::too_many_arguments)]
    pub fn local(
        id: TunnelId,
        host_id: HostId,
        name: impl Into<String>,
        bind_addr: impl Into<String>,
        bind_port: u16,
        target_host: impl Into<String>,
        target_port: u16,
        auto_start: bool,
    ) -> Self {
        Self {
            id,
            host_id,
            name: name.into(),
            kind: TunnelKind::Local,
            bind_addr: bind_addr.into(),
            bind_port,
            target_host: Some(target_host.into()),
            target_port: Some(target_port),
            auto_start,
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn remote(
        id: TunnelId,
        host_id: HostId,
        name: impl Into<String>,
        bind_addr: impl Into<String>,
        bind_port: u16,
        target_host: impl Into<String>,
        target_port: u16,
        auto_start: bool,
    ) -> Self {
        Self {
            id,
            host_id,
            name: name.into(),
            kind: TunnelKind::Remote,
            bind_addr: bind_addr.into(),
            bind_port,
            target_host: Some(target_host.into()),
            target_port: Some(target_port),
            auto_start,
        }
    }

    pub fn dynamic(
        id: TunnelId,
        host_id: HostId,
        name: impl Into<String>,
        bind_addr: impl Into<String>,
        bind_port: u16,
        auto_start: bool,
    ) -> Self {
        Self {
            id,
            host_id,
            name: name.into(),
            kind: TunnelKind::Dynamic,
            bind_addr: bind_addr.into(),
            bind_port,
            target_host: None,
            target_port: None,
            auto_start,
        }
    }

    /// Validates required endpoints for `-L`, `-R`, and `-D`.
    pub fn validate(&self) -> Result<(), String> {
        if self.name.trim().is_empty() {
            return Err("隧道名称不能为空".to_owned());
        }
        if self.bind_addr.trim().is_empty() {
            return Err("监听地址不能为空".to_owned());
        }
        if self.kind.requires_target() {
            let host = self
                .target_host
                .as_deref()
                .map(str::trim)
                .unwrap_or_default();
            if host.is_empty() {
                return Err(format!("{} 隧道必须填写目标主机", self.kind.flag()));
            }
            let port = self.target_port.unwrap_or(0);
            if port == 0 {
                return Err(format!(
                    "{} 隧道必须填写 1-65535 之间的目标端口",
                    self.kind.flag()
                ));
            }
        }
        Ok(())
    }

    /// Formats a human-readable endpoint mapping string for Tunnel cards.
    pub fn endpoint_summary(&self, effective_bind_port: Option<u16>) -> String {
        let port = effective_bind_port.unwrap_or(self.bind_port);
        match self.kind {
            TunnelKind::Local => format!(
                "{}:{} -> {}:{}",
                self.bind_addr,
                port,
                self.target_host.as_deref().unwrap_or("?"),
                self.target_port.unwrap_or(0),
            ),
            TunnelKind::Remote => format!(
                "{}:{} <- {}:{}",
                self.bind_addr,
                port,
                self.target_host.as_deref().unwrap_or("?"),
                self.target_port.unwrap_or(0),
            ),
            TunnelKind::Dynamic => format!("{}:{port} (SOCKS5)", self.bind_addr),
        }
    }

    /// Formats a ready-to-use copyable endpoint or proxy URI for clipboard actions.
    pub fn copyable_endpoint(&self, effective_bind_port: Option<u16>) -> String {
        let port = effective_bind_port.unwrap_or(self.bind_port);
        let addr = self.bind_addr.trim();
        let is_ipv6 = match addr.split_once('%') {
            Some((host, zone)) => {
                !zone.is_empty()
                    && zone
                        .chars()
                        .all(|ch| ch.is_ascii_alphanumeric() || matches!(ch, '.' | '-' | '_'))
                    && host.parse::<std::net::Ipv6Addr>().is_ok()
            }
            None => addr.parse::<std::net::Ipv6Addr>().is_ok(),
        };
        let formatted_addr = if is_ipv6 {
            format!("[{addr}]")
        } else {
            addr.to_owned()
        };
        match self.kind {
            TunnelKind::Dynamic => format!("socks5://{formatted_addr}:{port}"),
            TunnelKind::Local | TunnelKind::Remote => format!("{formatted_addr}:{port}"),
        }
    }
}

/// Input payload for creating or updating a **Tunnel** strictly inside the encrypted **Vault**.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelDraft {
    pub id: Option<TunnelId>,
    pub host_id: HostId,
    pub name: String,
    pub kind: TunnelKind,
    pub bind_addr: String,
    pub bind_port: u16,
    pub target_host: Option<String>,
    pub target_port: Option<u16>,
    pub auto_start: bool,
}

impl TunnelDraft {
    pub fn validate(&self) -> Result<(), String> {
        let probe = self.clone().into_spec(self.id.unwrap_or(TunnelId(0)));
        probe.validate()
    }

    pub fn into_spec(self, id: TunnelId) -> TunnelSpec {
        let (target_host, target_port) = if self.kind.requires_target() {
            (
                self.target_host.map(|s| s.trim().to_owned()),
                self.target_port,
            )
        } else {
            (None, None)
        };
        TunnelSpec {
            id,
            host_id: self.host_id,
            name: self.name.trim().to_owned(),
            kind: self.kind,
            bind_addr: self.bind_addr.trim().to_owned(),
            bind_port: self.bind_port,
            target_host,
            target_port,
            auto_start: self.auto_start,
        }
    }
}

/// Live runtime lifecycle status of a **Tunnel**.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum TunnelStatus {
    #[default]
    Stopped,
    Starting,
    Active,
    Error(String),
}

impl TunnelStatus {
    pub fn short_label(&self) -> &'static str {
        match self {
            Self::Stopped => "STOPPED",
            Self::Starting => "STARTING",
            Self::Active => "ACTIVE",
            Self::Error(_) => "ERROR",
        }
    }

    pub fn is_active(&self) -> bool {
        matches!(self, Self::Active)
    }

    pub fn is_running_or_starting(&self) -> bool {
        matches!(self, Self::Starting | Self::Active)
    }
}

/// Real-time bidirectional byte counters and active forwarded connection count for one **Tunnel**.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TunnelTrafficSnapshot {
    /// Bytes transmitted from the local side into the SSH tunnel.
    pub bytes_tx: u64,
    /// Bytes received from the SSH tunnel toward the local side.
    pub bytes_rx: u64,
    /// Number of currently open proxied TCP streams on this **Tunnel**.
    pub active_connections: u32,
}

/// Read-only card projection rendered by `feature-port-forward`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TunnelCardProjection {
    pub spec: TunnelSpec,
    pub host_label: String,
    pub effective_bind_port: Option<u16>,
    pub status: TunnelStatus,
    pub traffic: TunnelTrafficSnapshot,
}

/// Non-blocking runtime events emitted from `ssh-core::TunnelManager` toward Phase 1 (`Ingest`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TunnelEvent {
    StatusChanged {
        tunnel_id: TunnelId,
        host_id: HostId,
        status: TunnelStatus,
        effective_bind_port: Option<u16>,
    },
    TrafficUpdated {
        tunnel_id: TunnelId,
        host_id: HostId,
        traffic: TunnelTrafficSnapshot,
    },
}

/// Narrow non-generic host interface for `feature-port-forward` (`ADR-0003`, Red Line #2).
///
/// Extends `VaultHost` so **Tunnel** CRUD persists strictly into the encrypted **Vault** and
/// marks `vault_dirty`, while runtime start/stop actions emit `AppCommand`s for Tier-4 `React`.
pub trait TunnelHost: VaultHost {
    /// Non-blocking drain of newly produced `TunnelEvent`s during Phase 1 (`Ingest`).
    fn drain_tunnel_events(&mut self) -> Vec<TunnelEvent>;
    /// Returns the currently focused **Pane**'s `(HostId, host_label)`, if any.
    fn focused_tunnel_host(&self) -> Option<(HostId, String)>;
    /// Queues an `AppCommand` for deterministic routing in Phase 3 (`React`).
    fn push_tunnel_command(&mut self, cmd: AppCommand);
    /// Emits an observable `AppEvent`.
    fn emit_tunnel_event(&mut self, event: AppEvent);
}

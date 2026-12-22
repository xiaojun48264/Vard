//! Tier-4 reconnect recovery orchestrator (`docs/architecture.md` §4.1, Milestone 4 #16).
//!
//! Coordinates honest post-disconnect recovery across all four multiplexed **Channel** types on a
//! rebuilt **Transport Session** without blocking the Rune GPU UI thread (Red Line #4):
//! 1. Rebind all open terminal **Panes** onto fresh PTY **Channels** while preserving their
//!    existing `VtWorkerHandle`s and `libghostty-vt` scrollback history (supporting optional
//!    `auto_tmux_session` attach or honest visual reconnect divider).
//! 2. Rebuild all previously enabled `-L` / `-R` / `-D` **Tunnels** via `TunnelManager::rebind_transport`.
//! 3. Reopen the SFTP subsystem **Channel** and automatically resume interrupted file transfers.
//! 4. Resume lightweight Exec metrics polling if enabled by the user (staying silent if disabled).

use app_kernel::{HostId, MetricsTarget, PaneId};
use ssh_core::TransportKey;

use crate::metrics_runtime::DesktopMetricsRuntime;
use crate::session_bridge::DesktopSessionBridge;
use crate::sftp_runtime::DesktopSftpRuntime;
use crate::tunnel_runtime::DesktopTunnelRuntime;

/// Summary of recovery actions scheduled when a **Transport Session** reconnects.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct ReconnectRecoveryReport {
    pub panes_rebound: usize,
    pub tunnels_rebound: usize,
    pub sftp_recovered: bool,
    pub metrics_resumed: bool,
}

/// Suspends active host channels cleanly when a **Transport Session** enters `Reconnecting`,
/// preserving every **Pane**'s VT Worker and full scrollback history.
pub fn handle_host_reconnecting(
    host_id: HostId,
    session_bridge: Option<&mut DesktopSessionBridge>,
    metrics: &mut DesktopMetricsRuntime,
) {
    if let Some(bridge) = session_bridge {
        bridge.mark_host_reconnecting(host_id);
    }
    metrics.pause_host(host_id);
}

/// Orchestrates full multiplexed **Channel** recovery once `SessionPool` emits
/// `SshEvent::TransportReconnected`.
pub fn handle_transport_reconnected(
    host_id: HostId,
    transport_key: &TransportKey,
    focused_pane: Option<(PaneId, HostId, String)>,
    session_bridge: Option<&mut DesktopSessionBridge>,
    tunnel: &mut DesktopTunnelRuntime,
    sftp: &DesktopSftpRuntime,
    metrics: &mut DesktopMetricsRuntime,
) -> ReconnectRecoveryReport {
    let Some(bridge) = session_bridge else {
        return ReconnectRecoveryReport::default();
    };
    let Some((rt, transport)) = bridge.connected_transport_for_key(transport_key) else {
        return ReconnectRecoveryReport::default();
    };

    // 1. Rebind all open PTY Panes preserving existing VT Worker & scrollback.
    let panes_rebound = bridge.rebind_host_panes(host_id, transport_key, &transport);

    // 2. Rebuild all previously enabled -L / -R / -D Tunnels on the new Transport Session.
    let tunnels_rebound = tunnel.rebind_host_transport(host_id, rt.clone(), transport.clone());

    // 3. Reopen SFTP Channel and auto-resume any interrupted (non-user-cancelled) transfers.
    let sftp_recovered = sftp.recover_host_transport(host_id, rt.clone(), transport.clone());

    // 4. Clear reconnect pause for `host_id` and resume lightweight Exec metrics if enabled and
    // focused on this Host (stay silent if disabled).
    metrics.resume_host(host_id);
    let mut metrics_resumed = false;
    if metrics.is_enabled()
        && let Some((pane_id, focused_host_id, host_label)) = focused_pane
        && focused_host_id == host_id
    {
        metrics.resume_with_transport(
            &rt,
            transport,
            MetricsTarget {
                pane_id,
                host_id,
                host_label,
            },
        );
        metrics_resumed = metrics.is_polling();
    }

    ReconnectRecoveryReport {
        panes_rebound,
        tunnels_rebound,
        sftp_recovered,
        metrics_resumed,
    }
}

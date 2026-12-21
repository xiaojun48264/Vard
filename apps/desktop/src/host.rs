//! Live `DesktopHost` wiring `vt-core` VT Worker and `ssh-core` (real `russh` session or local
//! loopback channel) to the 4-phase tick loop with zero blocking I/O and zero `blocking_send` on
//! the Rune GPU thread.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use app_kernel::{
    AppCommand, AppEvent, Environment, HostId, HostSummary, PaneId, PaneSummary, PersistTarget,
    PtySendResult, TabId, TerminalHost, VaultHost, VaultStatusProjection, WorkspaceHost,
    WorkspaceSummary,
};
use crossbeam_channel::{Receiver, TryRecvError};
use parking_lot::Mutex;
use rune::Waker;
use ssh_core::{AuthChallenge, LocalLoopbackPty, SshEvent, SshSessionHandle, spawn_ssh_session};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use vt_core::{
    GridPos, PtyOutbound, RenderSnapshot, VtControl, VtEffectEvent, VtWorkerConfig, VtWorkerHandle,
    spawn_vt_worker,
};

use crate::ssh_launch::SshLaunchConfig;
use crate::tick::TickHost;
use crate::vault_runtime::{VaultBootstrapConfig, VaultRuntime};

enum TransportBackend {
    Loopback(LocalLoopbackPty),
    Ssh {
        session: SshSessionHandle,
        rx_auth_challenges: mpsc::Receiver<AuthChallenge>,
        rx_ssh_events: mpsc::Receiver<SshEvent>,
        // Dropped last so background SSH tasks are aborted before the Tokio runtime shuts down.
        _runtime: tokio::runtime::Runtime,
    },
}

/// Production host implementation for the desktop shell.
pub struct DesktopHost {
    owned_pane_id: PaneId,
    focused_pane_id: Option<PaneId>,
    summary: PaneSummary,
    worker: Option<VtWorkerHandle>,
    backend: Option<TransportBackend>,
    waker_slot: Arc<Mutex<Option<Waker>>>,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
    pending_copy_replies: VecDeque<(PaneId, Receiver<String>)>,
    layout_dirty: bool,
    persist_scheduled_count: Arc<AtomicU64>,
    vault: VaultRuntime,
}

impl DesktopHost {
    pub fn new(pane_id: PaneId, host_label: impl Into<String>, environment: Environment) -> Self {
        Self::build(pane_id, host_label, environment, None)
    }

    pub fn new_with_vault(
        pane_id: PaneId,
        host_label: impl Into<String>,
        environment: Environment,
        vault_config: VaultBootstrapConfig,
    ) -> Self {
        Self::build(pane_id, host_label, environment, Some(vault_config))
    }

    fn build(
        pane_id: PaneId,
        host_label: impl Into<String>,
        environment: Environment,
        vault_config: Option<VaultBootstrapConfig>,
    ) -> Self {
        let host_label = host_label.into();
        let waker_slot: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let waker_for_worker = Arc::clone(&waker_slot);
        let waker_for_vault = Arc::clone(&waker_slot);

        let (loopback, rx_pty_out, tx_pty_in) = LocalLoopbackPty::spawn(host_label.clone());
        let worker = spawn_vt_worker(
            VtWorkerConfig::default(),
            rx_pty_out,
            tx_pty_in,
            move || {
                if let Some(waker) = waker_for_worker.lock().as_ref() {
                    waker();
                }
            },
        );

        let vault = match vault_config {
            Some(cfg) => VaultRuntime::bootstrap(cfg, waker_for_vault, 0.0),
            None => VaultRuntime::new_ephemeral(waker_for_vault),
        };

        Self {
            owned_pane_id: pane_id,
            focused_pane_id: Some(pane_id),
            summary: PaneSummary {
                pane_id,
                tab_id: TabId(1),
                host_id: HostId(1),
                host_label,
                environment,
                title: "local loopback".to_owned(),
                cwd: Some("/workspace".to_owned()),
                connected: true,
            },
            worker: Some(worker),
            backend: Some(TransportBackend::Loopback(loopback)),
            waker_slot,
            commands: VecDeque::new(),
            events: Vec::new(),
            pending_copy_replies: VecDeque::new(),
            layout_dirty: false,
            persist_scheduled_count: Arc::new(AtomicU64::new(0)),
            vault,
        }
    }

    /// Launches a real `russh` SSH2 PTY session on a background Tokio runtime (zero sync I/O or
    /// `block_on` on the Rune UI thread) wired into a dedicated `vt-core` VT Worker and an
    /// ephemeral in-memory Vault (used by tests and default `DesktopApp::new_ssh`).
    pub fn connect_ssh(pane_id: PaneId, launch: SshLaunchConfig) -> Self {
        Self::connect_ssh_inner(pane_id, launch, None)
    }

    /// Launches a real `russh` SSH2 PTY session paired with an explicit **Vault** bootstrap config.
    pub fn connect_ssh_with_vault(
        pane_id: PaneId,
        launch: SshLaunchConfig,
        vault_config: VaultBootstrapConfig,
    ) -> Self {
        Self::connect_ssh_inner(pane_id, launch, Some(vault_config))
    }

    fn connect_ssh_inner(
        pane_id: PaneId,
        launch: SshLaunchConfig,
        vault_config: Option<VaultBootstrapConfig>,
    ) -> Self {
        let waker_slot: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let waker_for_ssh = Arc::clone(&waker_slot);
        let waker_for_worker = Arc::clone(&waker_slot);
        let waker_for_vault = Arc::clone(&waker_slot);

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("vard-ssh-tokio")
            .enable_all()
            .build()
            .expect("failed to build background Tokio runtime for ssh-core");

        let host_id = launch.connect.host_id;
        let vt_cfg = VtWorkerConfig {
            cols: launch.connect.initial_cols.max(1),
            rows: launch.connect.initial_rows.max(1),
            ..VtWorkerConfig::default()
        };

        let channels = spawn_ssh_session(runtime.handle(), launch.connect, move || {
            if let Some(waker) = waker_for_ssh.lock().as_ref() {
                waker();
            }
        });

        let worker = spawn_vt_worker(
            vt_cfg,
            channels.rx_pty_output,
            channels.tx_pty_input,
            move || {
                if let Some(waker) = waker_for_worker.lock().as_ref() {
                    waker();
                }
            },
        );

        let vault = match vault_config {
            Some(cfg) => VaultRuntime::bootstrap(cfg, waker_for_vault, 0.0),
            None => VaultRuntime::new_ephemeral(waker_for_vault),
        };

        Self {
            owned_pane_id: pane_id,
            focused_pane_id: Some(pane_id),
            summary: PaneSummary {
                pane_id,
                tab_id: TabId(1),
                host_id,
                host_label: launch.host_label,
                environment: launch.environment,
                title: "connecting...".to_owned(),
                cwd: None,
                connected: false,
            },
            worker: Some(worker),
            backend: Some(TransportBackend::Ssh {
                session: channels.handle,
                rx_auth_challenges: channels.rx_auth_challenges,
                rx_ssh_events: channels.rx_events,
                _runtime: runtime,
            }),
            waker_slot,
            commands: VecDeque::new(),
            events: Vec::new(),
            pending_copy_replies: VecDeque::new(),
            layout_dirty: false,
            persist_scheduled_count: Arc::new(AtomicU64::new(0)),
            vault,
        }
    }

    /// Registers the Rune UI `Waker` from `AppSpec::setup` so VT Worker snapshots and SSH events
    /// wake frames, and immediately triggers one wake to prevent lost-wakeup races for any early
    /// `AuthChallenge`, `SshEvent`, or coalesced `dirty` snapshot produced before `setup`.
    pub fn set_waker(&self, waker: Waker) {
        let initial_wake = Arc::clone(&waker);
        *self.waker_slot.lock() = Some(waker);
        initial_wake();
    }

    pub fn summary(&self) -> &PaneSummary {
        &self.summary
    }

    /// Drains observable `AppEvent`s produced during ticks so the Rune shell can dispatch
    /// clipboard/URL side effects cleanly via `Tx`.
    pub fn drain_events(&mut self) -> Vec<AppEvent> {
        std::mem::take(&mut self.events)
    }

    /// Drains recorded `AppEvent`s (used by integration tests verifying async tick outcomes).
    pub fn drain_events_for_test(&mut self) -> Vec<AppEvent> {
        self.drain_events()
    }

    /// Reports whether the active Vault session currently holds an in-memory DEK.
    pub fn vault_has_active_dek(&self) -> bool {
        self.vault.has_active_dek()
    }
}

impl Drop for DesktopHost {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            worker.join();
        }
        if let Some(backend) = self.backend.take() {
            match backend {
                TransportBackend::Loopback(loopback) => loopback.join(),
                TransportBackend::Ssh {
                    mut session,
                    rx_auth_challenges,
                    rx_ssh_events,
                    _runtime,
                } => {
                    session.abort();
                    drop(rx_auth_challenges);
                    drop(rx_ssh_events);
                    _runtime.shutdown_background();
                }
            }
        }
    }
}

impl TerminalHost for DesktopHost {
    fn take_dirty_snapshot(&mut self, pane_id: PaneId) -> Option<RenderSnapshot> {
        if pane_id != self.owned_pane_id {
            return None;
        }
        let worker = self.worker.as_ref()?;
        // Microsecond O(1) swap: only lock `FairMutex` when dirty, moving the snapshot out
        // without deep-cloning cells under the lock (ADR-0001).
        if !worker.bridge.dirty.swap(false, Ordering::Acquire) {
            return None;
        }
        let mut guard = worker.bridge.snapshot.lock();
        Some(std::mem::take(&mut *guard))
    }

    fn drain_vt_events(&mut self, pane_id: PaneId) -> Vec<VtEffectEvent> {
        if pane_id != self.owned_pane_id {
            return Vec::new();
        }
        let Some(worker) = self.worker.as_ref() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        while let Ok(ev) = worker.bridge.rx_vt_events.try_recv() {
            out.push(ev);
        }
        out
    }

    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl WorkspaceHost for DesktopHost {
    fn workspace_summary(&self) -> WorkspaceSummary {
        WorkspaceSummary {
            active_tab_id: self.summary.tab_id,
            focused_pane_id: self.focused_pane_id,
        }
    }

    fn focused_pane(&self) -> Option<PaneId> {
        self.focused_pane_id
    }

    fn pane_summary(&self, pane_id: PaneId) -> Option<PaneSummary> {
        (pane_id == self.owned_pane_id).then(|| self.summary.clone())
    }

    fn set_focused_pane(&mut self, pane_id: PaneId) {
        self.focused_pane_id = Some(pane_id);
    }

    fn update_pane_title(&mut self, pane_id: PaneId, title: String) {
        if pane_id == self.owned_pane_id {
            self.summary.title = title;
        }
    }

    fn update_pane_cwd(&mut self, pane_id: PaneId, cwd: String) {
        if pane_id == self.owned_pane_id {
            self.summary.cwd = Some(cwd);
        }
    }

    fn mark_layout_dirty(&mut self) {
        self.layout_dirty = true;
    }
}

impl VaultHost for DesktopHost {
    fn vault_status(&self) -> VaultStatusProjection {
        self.vault.status()
    }

    fn host_summaries(&self) -> Vec<HostSummary> {
        self.vault.host_summaries()
    }

    fn mark_vault_dirty(&mut self) {
        self.vault.mark_vault_dirty();
    }

    fn mark_vard_ssh_config_dirty(&mut self) {
        self.vault.mark_vard_ssh_config_dirty();
    }
}

impl TickHost for DesktopHost {
    fn send_vt_control(&mut self, pane_id: PaneId, ctrl: VtControl) -> bool {
        if pane_id != self.owned_pane_id {
            return false;
        }
        self.worker
            .as_ref()
            .is_some_and(|w| w.bridge.tx_vt_ctrl.try_send(ctrl).is_ok())
    }

    fn try_send_pty(&mut self, pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult {
        if pane_id != self.owned_pane_id {
            return PtySendResult::Disconnected;
        }
        let Some(worker) = self.worker.as_ref() else {
            return PtySendResult::Disconnected;
        };
        // Red Line #4: UI thread MUST use non-blocking `try_send`, never `blocking_send`.
        match worker.bridge.tx_pty_input.try_send(outbound) {
            Ok(()) => PtySendResult::Sent,
            Err(TrySendError::Full(_)) => PtySendResult::Full,
            Err(TrySendError::Closed(_)) => PtySendResult::Disconnected,
        }
    }

    fn request_copy_selection(&mut self, pane_id: PaneId, start: GridPos, end: GridPos) -> bool {
        if pane_id != self.owned_pane_id {
            return false;
        }
        let (tx, rx) = crossbeam_channel::bounded(1);
        if self.send_vt_control(
            pane_id,
            VtControl::CopySelection {
                start,
                end,
                reply: tx,
            },
        ) {
            self.pending_copy_replies.push_back((pane_id, rx));
            true
        } else {
            false
        }
    }

    fn drain_completed_copies(&mut self) -> Vec<(PaneId, String)> {
        let mut completed = Vec::new();
        let mut remaining = VecDeque::with_capacity(self.pending_copy_replies.len());
        while let Some((pane_id, rx)) = self.pending_copy_replies.pop_front() {
            match rx.try_recv() {
                Ok(text) => completed.push((pane_id, text)),
                Err(TryRecvError::Empty) => remaining.push_back((pane_id, rx)),
                Err(TryRecvError::Disconnected) => {}
            }
        }
        self.pending_copy_replies = remaining;
        completed
    }

    fn pop_command(&mut self) -> Option<AppCommand> {
        self.commands.pop_front()
    }

    fn take_layout_dirty(&mut self) -> bool {
        std::mem::take(&mut self.layout_dirty)
    }

    fn take_vault_dirty(&mut self) -> bool {
        self.vault.take_vault_dirty()
    }

    fn take_vard_ssh_config_dirty(&mut self) -> bool {
        self.vault.take_vard_ssh_config_dirty()
    }

    fn schedule_async_persist(&mut self) {
        self.persist_scheduled_count.fetch_add(1, Ordering::Relaxed);
    }

    fn drain_auth_challenges(&mut self) -> Vec<AuthChallenge> {
        let Some(TransportBackend::Ssh {
            rx_auth_challenges, ..
        }) = self.backend.as_mut()
        else {
            return Vec::new();
        };
        let mut out = Vec::new();
        while let Ok(challenge) = rx_auth_challenges.try_recv() {
            out.push(challenge);
        }
        out
    }

    fn drain_ssh_events(&mut self) -> Vec<SshEvent> {
        let Some(TransportBackend::Ssh { rx_ssh_events, .. }) = self.backend.as_mut() else {
            return Vec::new();
        };
        let mut out = Vec::new();
        while let Ok(event) = rx_ssh_events.try_recv() {
            out.push(event);
        }
        out
    }

    fn set_pane_connected(&mut self, pane_id: PaneId, connected: bool) {
        if pane_id == self.owned_pane_id {
            self.summary.connected = connected;
            if connected && self.summary.title == "connecting..." {
                self.summary.title = "ssh".to_owned();
            }
        }
    }

    fn schedule_async_persist_target(&mut self, target: PersistTarget) {
        self.persist_scheduled_count.fetch_add(1, Ordering::Relaxed);
        self.vault.schedule_async_persist(target, &mut self.events);
    }

    fn ingest_vault(&mut self, now_secs: f64) -> bool {
        self.vault.ingest(now_secs, &mut self.events)
    }

    fn record_vault_activity(&mut self, now_secs: f64) {
        self.vault.record_activity(now_secs);
    }

    fn handle_vault_command(&mut self, cmd: AppCommand, now_secs: f64) -> bool {
        self.vault.handle_command(cmd, now_secs, &mut self.events)
    }
}

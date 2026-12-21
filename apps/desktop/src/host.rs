//! Live `DesktopHost` wiring `vt-core` VT Worker and `ssh-core` local loopback channel to the
//! 4-phase tick loop with zero blocking I/O and zero `blocking_send` on the Rune GPU thread.

use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use app_kernel::{
    AppCommand, AppEvent, Environment, HostId, PaneId, PaneSummary, PtySendResult, TabId,
    TerminalHost, WorkspaceHost, WorkspaceSummary,
};
use crossbeam_channel::{Receiver, TryRecvError};
use parking_lot::Mutex;
use rune::Waker;
use ssh_core::LocalLoopbackPty;
use tokio::sync::mpsc::error::TrySendError;
use vt_core::{
    GridPos, PtyOutbound, RenderSnapshot, VtControl, VtEffectEvent, VtWorkerConfig, VtWorkerHandle,
    spawn_vt_worker,
};

use crate::tick::TickHost;

/// Production host implementation for the desktop shell.
pub struct DesktopHost {
    owned_pane_id: PaneId,
    focused_pane_id: Option<PaneId>,
    summary: PaneSummary,
    worker: Option<VtWorkerHandle>,
    loopback: Option<LocalLoopbackPty>,
    waker_slot: Arc<Mutex<Option<Waker>>>,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
    pending_copy_replies: VecDeque<(PaneId, Receiver<String>)>,
    layout_dirty: bool,
    persist_scheduled_count: Arc<AtomicU64>,
}

impl DesktopHost {
    pub fn new(pane_id: PaneId, host_label: impl Into<String>, environment: Environment) -> Self {
        let host_label = host_label.into();
        let waker_slot: Arc<Mutex<Option<Waker>>> = Arc::new(Mutex::new(None));
        let waker_for_worker = Arc::clone(&waker_slot);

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
            loopback: Some(loopback),
            waker_slot,
            commands: VecDeque::new(),
            events: Vec::new(),
            pending_copy_replies: VecDeque::new(),
            layout_dirty: false,
            persist_scheduled_count: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Registers the Rune UI `Waker` from `AppSpec::setup` so VT Worker snapshots wake frames.
    pub fn set_waker(&self, waker: Waker) {
        *self.waker_slot.lock() = Some(waker);
    }

    pub fn summary(&self) -> &PaneSummary {
        &self.summary
    }

    /// Drains observable `AppEvent`s produced during ticks so the Rune shell can dispatch
    /// clipboard/URL side effects cleanly via `Tx`.
    pub fn drain_events(&mut self) -> Vec<AppEvent> {
        std::mem::take(&mut self.events)
    }
}

impl Drop for DesktopHost {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            worker.join();
        }
        if let Some(loopback) = self.loopback.take() {
            loopback.join();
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

    fn schedule_async_persist(&mut self) {
        // M1 has no on-disk layout/Vault persistence yet (M2 adds Vault/layout files).
        // Record the debounced dispatch without performing any sync I/O on the UI thread.
        self.persist_scheduled_count.fetch_add(1, Ordering::Relaxed);
    }
}

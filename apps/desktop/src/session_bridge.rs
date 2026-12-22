//! Multi-**Pane** pooled SSH2 session bridge for `apps/desktop`.
//!
//! Wires `ssh_core::SessionPool` (singleflight multiplexing + `ProxyJump` **Jump Chain**) to
//! per-**Pane** dedicated `vt-core` VT Worker threads while upholding Red Line #4 (zero sync I/O,
//! zero `block_on`, and strictly non-blocking `try_send` on the Rune UI thread).

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::Ordering;

use app_kernel::{PaneId, PaneSummary, PtySendResult, SessionId, TabId};
use parking_lot::Mutex;
use rune::Waker;
use ssh_core::{
    AuthChallenge, MultiplexedPtyHandle, PooledTransportHandle, SessionPool, SessionPoolFeed,
    SshEvent, TransportKey,
};
use tokio::sync::mpsc::error::TrySendError;
use vt_core::{
    PtyOutbound, RenderSnapshot, VtControl, VtEffectEvent, VtWorkerConfig, VtWorkerHandle,
    spawn_vt_worker,
};

use crate::ssh_launch::SshLaunchConfig;

struct PooledPaneEntry {
    summary: PaneSummary,
    transport_key: TransportKey,
    worker: Option<VtWorkerHandle>,
    channel: MultiplexedPtyHandle,
}

impl Drop for PooledPaneEntry {
    fn drop(&mut self) {
        if let Some(worker) = self.worker.take() {
            worker.join();
        }
        self.channel.abort();
    }
}

/// Manages multiple concurrent terminal **Panes** backed by a single shared [`SessionPool`],
/// multiplexing all PTY **Channels** targeting the same **Host** and **Jump Chain** onto one
/// authenticated **Transport Session**.
pub struct DesktopSessionBridge {
    panes: HashMap<PaneId, PooledPaneEntry>,
    pool: SessionPool,
    feed: SessionPoolFeed,
    waker_slot: Arc<Mutex<Option<Waker>>>,
    // Dropped last so every VT Worker is joined and every PTY Channel task is aborted before the
    // Tokio runtime shuts down.
    runtime: Option<tokio::runtime::Runtime>,
}

impl DesktopSessionBridge {
    /// Creates a new pooled session bridge running `ssh-core` on a dedicated background Tokio
    /// runtime and waking `waker_slot` whenever VT snapshots, `AuthChallenge`s, or `SshEvent`s
    /// arrive.
    pub fn new(waker_slot: Arc<Mutex<Option<Waker>>>) -> Self {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .thread_name("vard-ssh-pool-tokio")
            .enable_all()
            .build()
            .expect("failed to build background Tokio runtime for DesktopSessionBridge");

        let waker_for_pool = Arc::clone(&waker_slot);
        let (pool, feed) = SessionPool::new(move || {
            if let Some(waker) = waker_for_pool.lock().as_ref() {
                waker();
            }
        });

        Self {
            panes: HashMap::new(),
            pool,
            feed,
            waker_slot,
            runtime: Some(runtime),
        }
    }

    /// Opens a new terminal **Pane** backed by the pooled **Transport Session** matching
    /// `launch.connect.transport_key()` without blocking the Rune UI thread.
    ///
    /// Calling this concurrently for multiple **Panes** targeting the same **Host** and **Jump
    /// Chain** coalesces the SSH handshake and authentication so they trigger **strictly once**.
    pub fn open_pooled_pane(
        &mut self,
        pane_id: PaneId,
        tab_id: TabId,
        launch: SshLaunchConfig,
    ) -> PaneSummary {
        let rt_handle = self
            .runtime
            .as_ref()
            .expect("DesktopSessionBridge runtime active")
            .handle();

        let host_id = launch.connect.host_id;
        let transport_key = launch.connect.transport_key();
        let vt_cfg = VtWorkerConfig {
            cols: launch.connect.initial_cols.max(1),
            rows: launch.connect.initial_rows.max(1),
            ..VtWorkerConfig::default()
        };

        let pending = self
            .pool
            .spawn_open_pty_for_pane(rt_handle, launch.connect, Some(pane_id));
        let waker_for_worker = Arc::clone(&self.waker_slot);
        let worker = spawn_vt_worker(
            vt_cfg,
            pending.rx_pty_output,
            pending.tx_pty_input,
            move || {
                if let Some(waker) = waker_for_worker.lock().as_ref() {
                    waker();
                }
            },
        );

        let summary = PaneSummary {
            pane_id,
            tab_id,
            host_id,
            host_label: launch.host_label,
            environment: launch.environment,
            title: "connecting...".to_owned(),
            cwd: None,
            connected: false,
        };

        self.panes.insert(
            pane_id,
            PooledPaneEntry {
                summary: summary.clone(),
                transport_key,
                worker: Some(worker),
                channel: pending.handle,
            },
        );

        summary
    }

    /// Closes a single **Pane** (joining its VT Worker and aborting its PTY **Channel**) without
    /// disconnecting the shared **Transport Session** used by sibling **Panes**.
    pub fn close_pane(&mut self, pane_id: PaneId) -> bool {
        self.panes.remove(&pane_id).is_some()
    }

    /// Closes a single **Pane** off the Rune GPU UI thread (Red Line #4: never blocks UI on
    /// `worker.join()`) without disconnecting the shared **Transport Session**.
    pub fn close_pane_nonblocking(&mut self, pane_id: PaneId) -> bool {
        let Some(entry) = self.panes.remove(&pane_id) else {
            return false;
        };
        let _ = std::thread::Builder::new()
            .name("vard-pooled-pane-reaper".to_owned())
            .spawn(move || drop(entry));
        true
    }

    /// Non-blocking PTY send (`try_send` only, Red Line #4).
    pub fn try_send_pty(&self, pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult {
        let Some(entry) = self.panes.get(&pane_id) else {
            return PtySendResult::Disconnected;
        };
        let Some(worker) = entry.worker.as_ref() else {
            return PtySendResult::Disconnected;
        };
        match worker.bridge.tx_pty_input.try_send(outbound) {
            Ok(()) => PtySendResult::Sent,
            Err(TrySendError::Full(_)) => PtySendResult::Full,
            Err(TrySendError::Closed(_)) => PtySendResult::Disconnected,
        }
    }

    /// Non-blocking VT control dispatch toward `pane_id`'s dedicated VT Worker.
    pub fn send_vt_control(&self, pane_id: PaneId, ctrl: VtControl) -> bool {
        self.panes
            .get(&pane_id)
            .and_then(|entry| entry.worker.as_ref())
            .is_some_and(|w| w.bridge.tx_vt_ctrl.try_send(ctrl).is_ok())
    }

    /// Swaps the latest `RenderSnapshot` out of `pane_id`'s VT Worker only when `dirty` is set
    /// (O(1) swap under `FairMutex`, ADR-0001).
    pub fn take_dirty_snapshot(&self, pane_id: PaneId) -> Option<RenderSnapshot> {
        let worker = self.panes.get(&pane_id)?.worker.as_ref()?;
        if !worker.bridge.dirty.swap(false, Ordering::Acquire) {
            return None;
        }
        let mut guard = worker.bridge.snapshot.lock();
        Some(std::mem::take(&mut *guard))
    }

    /// Drains semantic VT events (`CwdChanged`, `TitleChanged`, `Bell`) without blocking.
    pub fn drain_vt_events(&self, pane_id: PaneId) -> Vec<VtEffectEvent> {
        let Some(worker) = self.panes.get(&pane_id).and_then(|e| e.worker.as_ref()) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        while let Ok(ev) = worker.bridge.rx_vt_events.try_recv() {
            out.push(ev);
        }
        out
    }

    /// Drains all queued interactive `AuthChallenge` prompts from the pool without blocking.
    pub fn drain_auth_challenges(&mut self) -> Vec<AuthChallenge> {
        let mut out = Vec::new();
        while let Ok(ch) = self.feed.rx_auth_challenges.try_recv() {
            out.push(ch);
        }
        out
    }

    /// Drains all queued `SshEvent`s from the pool without blocking.
    pub fn drain_ssh_events(&mut self) -> Vec<SshEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.feed.rx_events.try_recv() {
            out.push(ev);
        }
        out
    }

    pub fn pane_count(&self) -> usize {
        self.panes.len()
    }

    pub fn pane_summary(&self, pane_id: PaneId) -> Option<&PaneSummary> {
        self.panes.get(&pane_id).map(|e| &e.summary)
    }

    pub fn active_transport_count(&self) -> usize {
        self.pool.active_session_count()
    }

    pub fn session_id_for(&self, key: &TransportKey) -> Option<SessionId> {
        self.pool.session_id_for(key)
    }

    pub fn pool(&self) -> &SessionPool {
        &self.pool
    }

    pub fn runtime_handle(&self) -> tokio::runtime::Handle {
        self.runtime
            .as_ref()
            .expect("DesktopSessionBridge runtime active")
            .handle()
            .clone()
    }

    /// Returns the active pooled **Transport Session** and Tokio runtime handle for `pane_id` if
    /// its multiplexed SSH transport is currently connected (non-blocking, Red Line #4).
    pub fn connected_transport_for_pane(
        &self,
        pane_id: PaneId,
    ) -> Option<(tokio::runtime::Handle, PooledTransportHandle)> {
        let entry = self.panes.get(&pane_id)?;
        let transport = self.pool.get_connected(&entry.transport_key)?;
        Some((self.runtime_handle(), transport))
    }
}

impl Drop for DesktopSessionBridge {
    fn drop(&mut self) {
        self.panes.clear();
        if let Some(rt) = self.runtime.take() {
            rt.shutdown_background();
        }
    }
}

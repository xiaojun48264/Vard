//! Multi-**Pane** pooled SSH2 session bridge for `apps/desktop`.
//!
//! Wires `ssh_core::SessionPool` (singleflight multiplexing + `ProxyJump` **Jump Chain** +
//! honest reconnect) to per-**Pane** dedicated `vt-core` VT Worker threads while upholding Red
//! Line #3 (bounded `64 x 16 KiB` backpressure) and Red Line #4 (zero sync I/O, zero `block_on`,
//! and strictly non-blocking `try_send` on the Rune UI thread).
//!
//! Each Pane keeps a stable bounded `tx_pty_output` feed into its dedicated `VtWorkerHandle` for
//! the entire Pane lifetime, allowing `rebind_host_panes` to attach fresh post-reconnect PTY
//! **Channels** cleanly beneath the preserved `libghostty-vt` scrollback history.

use std::collections::HashMap;
use std::sync::Arc;

use app_kernel::{
    HostId, PaneId, PaneSummary, PtySendResult, SessionId, TabId, TerminalAppearanceSettings,
};
use bytes::Bytes;
use parking_lot::Mutex;
use rune::Waker;
use ssh_core::{
    AuthChallenge, FleetBatchHandle, FleetBatchRequest, MultiplexedPtyHandle, NetworkRecoveryEvent,
    NetworkRecoveryProbeReport, PooledTransportHandle, PtyChannelConfig, SessionPool,
    SessionPoolFeed, SshEvent, TransportKey, build_tmux_attach_command,
    build_tmux_control_attach_command, spawn_fleet_batch,
};
use tokio::sync::mpsc;
use tokio::sync::mpsc::error::TrySendError;
use tokio::task::JoinHandle;
use vt_core::{
    PTY_OUTPUT_CHANNEL_CAPACITY, PtyOutbound, RenderSnapshot, TmuxControlEvent, TmuxControlParser,
    VtControl, VtEffectEvent, VtWorkerConfig, VtWorkerHandle, spawn_vt_worker,
};

use crate::session_recorder::{
    PaneRecordTap, RecorderMsg, new_pane_record_tap, tap_record_input, tap_record_output,
    tap_record_resize,
};
use crate::ssh_launch::SshLaunchConfig;
use crate::tmux_control::TMUX_CONTROL_EVENT_CAPACITY;

const TMUX_DETACH_DIVIDER: &[u8] = b"\r\n\x1b[38;2;139;148;158m--- [Vard] tmux \xe5\xb7\xb2\xe5\x88\x86\xe7\xa6\xbb\xef\xbc\x8c\xe5\xb7\xb2\xe6\x81\xa2\xe5\xa4\x8d\xe6\x99\xae\xe9\x80\x9a\xe7\xbb\x88\xe7\xab\xaf ---\x1b[0m\r\n";

struct PooledPaneEntry {
    summary: PaneSummary,
    transport_key: TransportKey,
    pty_config: PtyChannelConfig,
    auto_tmux_session: Option<String>,
    tmux_control_mode: bool,
    tmux_parser_reset: Option<mpsc::Sender<()>>,
    /// Stable bounded (`64 x 16 KiB`) PTY byte feed into this Pane's `VtWorkerHandle`. Keeping a
    /// clone here prevents `VtWorkerHandle` from seeing EOF during `Reconnecting`, preserving the
    /// entire `libghostty-vt` scrollback history across reconnects.
    tx_pty_output: Option<mpsc::Sender<Bytes>>,
    /// Non-blocking asciinema v2 `.cast` recording tap (`None` when recording is off).
    record_tap: PaneRecordTap,
    /// Bounded forwarder task copying PTY output into `record_tap` when recording is active.
    record_tap_task: Option<JoinHandle<()>>,
    /// Swappable outbound sender targeting the currently active PTY **Channel** (or `None` while
    /// reconnecting).
    input_target: Arc<Mutex<Option<mpsc::Sender<PtyOutbound>>>>,
    /// Forwards protocol-level VT Worker replies (DA1/DSR/OSC) to whichever PTY **Channel** is
    /// currently attached in `input_target`.
    vt_reply_router: Option<JoinHandle<()>>,
    worker: Option<VtWorkerHandle>,
    channel: MultiplexedPtyHandle,
}

impl Drop for PooledPaneEntry {
    fn drop(&mut self) {
        *self.record_tap.lock() = None;
        *self.input_target.lock() = None;
        if let Some(router) = self.vt_reply_router.take() {
            router.abort();
        }
        if let Some(tap_task) = self.record_tap_task.take() {
            tap_task.abort();
        }
        self.tx_pty_output.take();
        self.channel.abort();
        if let Some(worker) = self.worker.take() {
            worker.join();
        }
    }
}

/// Manages multiple concurrent terminal **Panes** backed by a single shared [`SessionPool`],
/// multiplexing all PTY **Channels** targeting the same **Host** and **Jump Chain** onto one
/// authenticated **Transport Session**.
pub struct DesktopSessionBridge {
    panes: HashMap<PaneId, PooledPaneEntry>,
    tmux_controls: HashMap<PaneId, mpsc::Receiver<TmuxControlEvent>>,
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
            tmux_controls: HashMap::new(),
            pool,
            feed,
            waker_slot,
            runtime: Some(runtime),
        }
    }

    /// Starts a Fleet Batch Run on the bridge's background runtime. The returned bounded result
    /// receiver is drained from `Ingest`, and each cancellation only drops its own Exec Channel.
    pub fn start_fleet_batch(&self, request: FleetBatchRequest) -> FleetBatchHandle {
        let runtime = self
            .runtime
            .as_ref()
            .expect("DesktopSessionBridge runtime active");
        let waker_slot = Arc::clone(&self.waker_slot);
        spawn_fleet_batch(runtime.handle(), self.pool.clone(), request, move || {
            if let Some(waker) = waker_slot.lock().as_ref() {
                waker();
            }
        })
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
        self.open_pooled_pane_with_appearance(
            pane_id,
            tab_id,
            launch,
            &TerminalAppearanceSettings::default(),
        )
    }

    pub fn open_pooled_pane_with_appearance(
        &mut self,
        pane_id: PaneId,
        tab_id: TabId,
        launch: SshLaunchConfig,
        appearance: &TerminalAppearanceSettings,
    ) -> PaneSummary {
        let rt_handle = self
            .runtime
            .as_ref()
            .expect("DesktopSessionBridge runtime active")
            .handle();

        let host_id = launch.connect.host_id;
        let transport_key = launch.connect.transport_key();
        let pty_config = PtyChannelConfig::from_connect_config(&launch.connect);
        let auto_tmux_session = launch.connect.auto_tmux_session.clone();
        let tmux_control_mode = launch.connect.tmux_control_mode;
        let palette = appearance.color_scheme.palette();
        let vt_cfg = VtWorkerConfig {
            cols: launch.connect.initial_cols.max(1),
            rows: launch.connect.initial_rows.max(1),
            default_fg: palette.fg,
            default_bg: palette.bg,
            cursor_color: Some(palette.cursor),
            palette: Some(palette.to_256_palette()),
            cursor_style: appearance.cursor_style.to_vt_cursor_shape(),
            cursor_blink: appearance.cursor_blink,
            ..VtWorkerConfig::default()
        };

        let (pane_tx_pty_output, mut tap_rx_pty_output) =
            mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
        let (vt_tx_pty_output, pane_rx_pty_output) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);
        let (vt_tx_pty_input, mut vt_rx_pty_input) = mpsc::channel(PTY_OUTPUT_CHANNEL_CAPACITY);

        let record_tap = new_pane_record_tap();
        let tap_for_task = Arc::clone(&record_tap);
        let mut tmux_parser_reset = None;
        let mut tmux_events_rx = None;
        let record_tap_task = if tmux_control_mode {
            let (tx_events, rx_events) =
                mpsc::channel::<TmuxControlEvent>(TMUX_CONTROL_EVENT_CAPACITY);
            let (reset_tx, mut reset_rx) = mpsc::channel::<()>(4);
            tmux_parser_reset = Some(reset_tx);
            tmux_events_rx = Some(rx_events);
            let waker_for_parser = Arc::clone(&self.waker_slot);
            rt_handle.spawn(async move {
                let wake = move || {
                    if let Some(waker) = waker_for_parser.lock().as_ref() {
                        waker();
                    }
                };
                let mut parser = TmuxControlParser::new();
                let mut in_control = false;
                let mut detached = false;
                loop {
                    tokio::select! {
                        biased;
                        reset = reset_rx.recv() => {
                            if reset.is_none() {
                                break;
                            }
                            parser.reset();
                            in_control = false;
                            detached = false;
                        }
                        chunk = tap_rx_pty_output.recv() => {
                            let Some(chunk) = chunk else { break; };
                            tap_record_output(&tap_for_task, &chunk);
                            if detached {
                                if vt_tx_pty_output.send(chunk).await.is_err() {
                                    break;
                                }
                                continue;
                            }
                            for event in parser.feed(&chunk) {
                                match event {
                                    TmuxControlEvent::PlainLine(line) => {
                                        if !in_control {
                                            let mut bytes = line.into_bytes();
                                            bytes.extend_from_slice(b"\r\n");
                                            if vt_tx_pty_output
                                                .send(Bytes::from(bytes))
                                                .await
                                                .is_err()
                                            {
                                                return;
                                            }
                                        }
                                    }
                                    TmuxControlEvent::Exit { reason } => {
                                        in_control = false;
                                        detached = true;
                                        let _ = vt_tx_pty_output
                                            .send(Bytes::from_static(TMUX_DETACH_DIVIDER))
                                            .await;
                                        if tx_events
                                            .send(TmuxControlEvent::Exit { reason })
                                            .await
                                            .is_err()
                                        {
                                            return;
                                        }
                                        wake();
                                    }
                                    other => {
                                        if !detached {
                                            in_control = true;
                                            if tx_events.send(other).await.is_err() {
                                                return;
                                            }
                                            wake();
                                        }
                                    }
                                }
                            }
                            if !detached && parser.saw_dcs_prefix() {
                                in_control = true;
                            }
                            if !in_control && !detached && parser.pending_len() > 0 {
                                let pending = parser.pending_bytes();
                                let maybe_control = pending.starts_with(b"%")
                                    || b"\x1bP1000p".starts_with(pending)
                                    || pending.starts_with(b"\x1bP1000p");
                                if !maybe_control {
                                    let raw = parser.take_partial();
                                    if vt_tx_pty_output.send(Bytes::from(raw)).await.is_err() {
                                        return;
                                    }
                                }
                            }
                            if detached {
                                for event in parser.finish() {
                                    if let TmuxControlEvent::PlainLine(line) = event {
                                        let mut bytes = line.into_bytes();
                                        bytes.extend_from_slice(b"\r\n");
                                        if vt_tx_pty_output
                                            .send(Bytes::from(bytes))
                                            .await
                                            .is_err()
                                        {
                                            return;
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            })
        } else {
            rt_handle.spawn(async move {
                while let Some(chunk) = tap_rx_pty_output.recv().await {
                    tap_record_output(&tap_for_task, &chunk);
                    if vt_tx_pty_output.send(chunk).await.is_err() {
                        break;
                    }
                }
            })
        };
        if let Some(rx) = tmux_events_rx {
            self.tmux_controls.insert(pane_id, rx);
        }

        let (channel_handle, channel_tx_input) = self.pool.spawn_open_pty_into_output(
            rt_handle,
            launch.connect,
            Some(pane_id),
            pane_tx_pty_output.clone(),
        );

        let input_target = Arc::new(Mutex::new(Some(channel_tx_input)));
        let router_target = Arc::clone(&input_target);
        let vt_reply_router = rt_handle.spawn(async move {
            while let Some(outbound) = vt_rx_pty_input.recv().await {
                let maybe_tx = router_target.lock().clone();
                if let Some(tx) = maybe_tx {
                    let _ = tx.try_send(outbound);
                }
            }
        });

        let waker_for_worker = Arc::clone(&self.waker_slot);
        let worker = spawn_vt_worker(vt_cfg, pane_rx_pty_output, vt_tx_pty_input, move || {
            if let Some(waker) = waker_for_worker.lock().as_ref() {
                waker();
            }
        });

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
                pty_config,
                auto_tmux_session,
                tmux_control_mode,
                tmux_parser_reset,
                tx_pty_output: Some(pane_tx_pty_output),
                record_tap,
                record_tap_task: Some(record_tap_task),
                input_target,
                vt_reply_router: Some(vt_reply_router),
                worker: Some(worker),
                channel: channel_handle,
            },
        );

        summary
    }

    /// Marks all Panes targeting `host_id` as reconnecting without stopping or recreating their
    /// dedicated `VtWorkerHandle`s so full `libghostty-vt` scrollback remains intact.
    pub fn mark_host_reconnecting(&mut self, host_id: HostId) {
        for entry in self.panes.values_mut() {
            if entry.summary.host_id == host_id {
                *entry.input_target.lock() = None;
                entry.summary.connected = false;
            }
        }
    }

    /// Rebinds every open Pane belonging to `(host_id, transport_key)` onto a freshly
    /// re-authenticated `transport` without recreating its `VtWorkerHandle` (preserving all prior
    /// VT scrollback).
    ///
    /// - When `auto_tmux_session` is configured on the Pane, opens a fresh PTY **Channel** and
    ///   automatically runs `tmux attach -t <name> || tmux new -s <name>`.
    /// - Otherwise (honest default mode), injects a clear visual reconnect divider line into the
    ///   existing VT Worker scrollback before attaching the fresh shell PTY **Channel**.
    pub fn rebind_host_panes(
        &mut self,
        host_id: HostId,
        transport_key: &TransportKey,
        transport: &PooledTransportHandle,
    ) -> usize {
        let rt_handle = self.runtime_handle();
        let mut rebound = 0usize;

        let _ = host_id;
        for (&pane_id, entry) in &mut self.panes {
            if entry.transport_key != *transport_key {
                continue;
            }
            let Some(tx_pty_output) = entry.tx_pty_output.clone() else {
                continue;
            };

            entry.channel.abort();
            if let Some(reset_tx) = entry.tmux_parser_reset.as_ref() {
                let _ = reset_tx.try_send(());
            }

            let (pre_banner, initial_command) = if entry.tmux_control_mode {
                let session = entry
                    .auto_tmux_session
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                    .unwrap_or(ssh_core::DEFAULT_TMUX_CONTROL_SESSION);
                (None, Some(build_tmux_control_attach_command(session)))
            } else {
                match entry.auto_tmux_session.as_deref() {
                    Some(session_name) if !session_name.trim().is_empty() => {
                        (None, Some(build_tmux_attach_command(session_name.trim())))
                    }
                    _ => {
                        let safe_label: String = entry
                            .summary
                            .host_label
                            .chars()
                            .filter(|ch| !ch.is_control())
                            .collect();
                        let divider = format!(
                            "\r\n\x1b[38;2;139;148;158m--- [Vard] 已重连至 {safe_label}（新 Shell 会话）---\x1b[0m\r\n"
                        );
                        (Some(Bytes::from(divider)), None)
                    }
                }
            };

            let (new_handle, new_tx_input) = transport.spawn_attach_pty_channel(
                &rt_handle,
                entry.pty_config.clone(),
                Some(pane_id),
                tx_pty_output,
                pre_banner,
                initial_command,
            );

            *entry.input_target.lock() = Some(new_tx_input);
            entry.channel = new_handle;
            rebound += 1;
        }

        rebound
    }

    /// Updates `auto_tmux_session` on all currently open Panes for `host_id` so subsequent
    /// reconnects pick up edits saved through Host Editor without mismatching the existing
    /// transport's `forward_agent` policy (newly opened Panes negotiate a distinct pooled slot).
    pub fn update_host_pane_settings(
        &mut self,
        host_id: HostId,
        auto_tmux_session: Option<String>,
        _forward_agent: bool,
    ) {
        for entry in self.panes.values_mut() {
            if entry.summary.host_id == host_id {
                entry.auto_tmux_session = auto_tmux_session.clone();
            }
        }
    }

    /// Synchronously wakes any active reconnect backoff sleep for `host_id` (non-blocking, Red
    /// Line #4).
    pub fn trigger_manual_reconnect_host(&self, host_id: HostId) -> bool {
        self.pool.trigger_manual_reconnect_host(host_id)
    }

    /// Drains parsed `tmux -CC` control-mode events for `control_pane` without blocking.
    pub fn drain_tmux_control_events(
        &mut self,
        control_pane: PaneId,
        max_events: usize,
    ) -> Vec<TmuxControlEvent> {
        let mut out = Vec::new();
        let mut disconnected = false;
        if let Some(rx) = self.tmux_controls.get_mut(&control_pane) {
            while out.len() < max_events {
                match rx.try_recv() {
                    Ok(event) => out.push(event),
                    Err(mpsc::error::TryRecvError::Empty) => break,
                    Err(mpsc::error::TryRecvError::Disconnected) => {
                        disconnected = true;
                        break;
                    }
                }
            }
        }
        if disconnected {
            self.tmux_controls.remove(&control_pane);
        }
        out
    }

    /// Returns the list of control-mode panes with active parser event streams.
    pub fn tmux_control_panes(&self) -> Vec<PaneId> {
        self.tmux_controls.keys().copied().collect()
    }

    /// Returns the swappable outbound PTY sender of `control_pane` (survives reconnect rebind) so
    /// mapped `tmux` Panes can encode lossless `send-keys -H` control commands into it.
    pub fn tmux_control_input_target(
        &self,
        control_pane: PaneId,
    ) -> Option<Arc<Mutex<Option<mpsc::Sender<PtyOutbound>>>>> {
        self.panes
            .get(&control_pane)
            .map(|entry| Arc::clone(&entry.input_target))
    }

    /// Forwards an OS sleep/wake or network-change event to the shared `SessionPool` so active
    /// **Transport Sessions** are probed and dead ones reconnect immediately (non-blocking).
    pub fn handle_network_recovery_event(
        &self,
        event: &NetworkRecoveryEvent,
    ) -> NetworkRecoveryProbeReport {
        self.pool.handle_network_recovery_event(event)
    }

    /// Closes a single **Pane** (joining its VT Worker and aborting its PTY **Channel**) without
    /// disconnecting the shared **Transport Session** used by sibling **Panes**.
    pub fn close_pane(&mut self, pane_id: PaneId) -> bool {
        self.tmux_controls.remove(&pane_id);
        self.panes.remove(&pane_id).is_some()
    }

    /// Closes a single **Pane** off the Rune GPU UI thread (Red Line #4: never blocks UI on
    /// `worker.join()`) without disconnecting the shared **Transport Session**.
    pub fn close_pane_nonblocking(&mut self, pane_id: PaneId) -> bool {
        self.tmux_controls.remove(&pane_id);
        let Some(entry) = self.panes.remove(&pane_id) else {
            return false;
        };
        let _ = std::thread::Builder::new()
            .name("vard-pooled-pane-reaper".to_owned())
            .spawn(move || drop(entry));
        true
    }

    /// Installs or clears the non-blocking `.cast` session recorder tap for `pane_id`.
    pub fn set_pane_record_tap(
        &self,
        pane_id: PaneId,
        sender: Option<crossbeam_channel::Sender<RecorderMsg>>,
    ) {
        if let Some(entry) = self.panes.get(&pane_id) {
            *entry.record_tap.lock() = sender;
        }
    }

    /// Non-blocking PTY send (`try_send` only, Red Line #4).
    pub fn try_send_pty(&self, pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult {
        let Some(entry) = self.panes.get(&pane_id) else {
            return PtySendResult::Disconnected;
        };
        let maybe_tx = entry.input_target.lock().clone();
        let Some(tx) = maybe_tx else {
            return PtySendResult::Disconnected;
        };
        match &outbound {
            PtyOutbound::Bytes(bytes) => tap_record_input(&entry.record_tap, bytes),
            PtyOutbound::Resize { cols, rows, .. } => {
                tap_record_resize(&entry.record_tap, *cols, *rows)
            }
            PtyOutbound::Signal(_) => {}
        }
        match tx.try_send(outbound) {
            Ok(()) => PtySendResult::Sent,
            Err(TrySendError::Full(_)) => PtySendResult::Full,
            Err(TrySendError::Closed(_)) => PtySendResult::Disconnected,
        }
    }

    /// Non-blocking VT control dispatch toward `pane_id`'s dedicated VT Worker.
    pub fn send_vt_control(&mut self, pane_id: PaneId, ctrl: VtControl) -> bool {
        let Some(entry) = self.panes.get_mut(&pane_id) else {
            return false;
        };
        if let VtControl::Resize {
            cols,
            rows,
            pixel_w,
            pixel_h,
        } = ctrl
        {
            entry.pty_config.cols = cols.max(1);
            entry.pty_config.rows = rows.max(1);
            entry.pty_config.pixel_w = pixel_w;
            entry.pty_config.pixel_h = pixel_h;
        }
        entry
            .worker
            .as_ref()
            .is_some_and(|w| w.bridge.tx_vt_ctrl.try_send(ctrl).is_ok())
    }

    /// Swaps the latest `RenderSnapshot` out of `pane_id`'s VT Worker only when `dirty` is set
    /// (O(1) swap under `FairMutex`, ADR-0001).
    pub fn take_dirty_snapshot(&self, pane_id: PaneId) -> Option<RenderSnapshot> {
        let worker = self.panes.get(&pane_id)?.worker.as_ref()?;
        worker.bridge.take_dirty_snapshot()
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

    /// Drains all queued `SshEvent`s from the pool without blocking, localizing transport error
    /// strings to Simplified Chinese at the desktop boundary.
    pub fn drain_ssh_events(&mut self) -> Vec<SshEvent> {
        let mut out = Vec::new();
        while let Ok(ev) = self.feed.rx_events.try_recv() {
            let ev = match ev {
                SshEvent::Error { host_id, message } => SshEvent::Error {
                    host_id,
                    message: ssh_core::localize_ssh_error_message(&message),
                },
                other => other,
            };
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

    /// Returns the active pooled **Transport Session** and Tokio runtime handle for `key` if
    /// connected (non-blocking, Red Line #4).
    pub fn connected_transport_for_key(
        &self,
        key: &TransportKey,
    ) -> Option<(tokio::runtime::Handle, PooledTransportHandle)> {
        let transport = self.pool.get_connected(key)?;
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

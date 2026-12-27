use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use app_kernel::{
    AppCommand, AppEvent, Environment, HostExplorerHost, HostId, HostSummary, PaneId, PaneSummary,
    PtySendResult, TabId, TerminalHost, VaultHost, VaultLockState, VaultStatusProjection,
    VaultUnlockMode, WorkspaceHost, WorkspaceSummary,
};
use bytes::Bytes;
use crossbeam_channel::{Receiver, TryRecvError};
use feature_terminal_surface::HoverLinkAction;
use vard_desktop::tick::{FrameCtx, PENDING_PTY_OUTBOUND_CAPACITY, TickHost, TickInput, run_tick};
use vard_desktop::{AppState, DesktopHost};
use vt_core::{
    Cell, CellStyle, CellWidth, GridPos, MouseButton, MouseEncodingFormat, MouseModeState,
    MouseTrackingMode, PtyOutbound, RenderSnapshot, TerminalKey, TerminalModifiers, ViewportGrid,
    ViewportRow, VtControl, VtEffectEvent,
};

pub(super) struct FakeHost {
    pub(super) policy: app_kernel::Osc52ClipboardPolicy,
    pending_output: Option<Receiver<Option<String>>>,
    owned_pane_id: PaneId,
    focused_pane_id: Option<PaneId>,
    pub(super) summary: PaneSummary,
    dirty_snapshot: Option<RenderSnapshot>,
    snapshot_take_calls: usize,
    pub(super) pending_vt_events: Vec<VtEffectEvent>,
    pub(super) sent_vt_controls: Vec<VtControl>,
    pub(super) sent_pty_outbounds: Vec<PtyOutbound>,
    pending_copy_replies: VecDeque<(PaneId, Receiver<String>)>,
    pty_send_mode: PtySendResult,
    commands: VecDeque<AppCommand>,
    pub(super) events: Vec<AppEvent>,
    layout_dirty: bool,
    persist_dispatches: usize,
}

impl FakeHost {
    pub(super) fn new(pane_id: PaneId, environment: Environment) -> Self {
        Self {
            policy: Default::default(),
            pending_output: None,
            owned_pane_id: pane_id,
            focused_pane_id: Some(pane_id),
            summary: PaneSummary {
                pane_id,
                tab_id: TabId(1),
                host_id: HostId(1),
                host_label: "test-host".to_owned(),
                environment,
                title: "shell".to_owned(),
                cwd: None,
                connected: true,
            },
            dirty_snapshot: None,
            snapshot_take_calls: 0,
            pending_vt_events: Vec::new(),
            sent_vt_controls: Vec::new(),
            sent_pty_outbounds: Vec::new(),
            pending_copy_replies: VecDeque::new(),
            pty_send_mode: PtySendResult::Sent,
            commands: VecDeque::new(),
            events: Vec::new(),
            layout_dirty: false,
            persist_dispatches: 0,
        }
    }
}

impl TerminalHost for FakeHost {
    fn take_dirty_snapshot(&mut self, pane_id: PaneId) -> Option<RenderSnapshot> {
        if pane_id != self.owned_pane_id {
            return None;
        }
        self.snapshot_take_calls += 1;
        self.dirty_snapshot.take()
    }

    fn drain_vt_events(&mut self, pane_id: PaneId) -> Vec<VtEffectEvent> {
        if pane_id != self.owned_pane_id {
            return Vec::new();
        }
        std::mem::take(&mut self.pending_vt_events)
    }

    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl WorkspaceHost for FakeHost {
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

impl VaultHost for FakeHost {
    fn osc52_clipboard_policy(&self) -> app_kernel::Osc52ClipboardPolicy {
        self.policy
    }

    fn vault_status(&self) -> VaultStatusProjection {
        VaultStatusProjection {
            lock_state: VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            },
            host_count: 0,
            snippet_count: 0,
            tunnel_count: 0,
            ssh_config_diagnostics: Vec::new(),
            managed_export_enabled: false,
            managed_include_configured: false,
            auto_lock_timeout_secs: None,
            sync_right_drawer_across_tabs: false,
            last_error: None,
        }
    }

    fn host_summaries(&self) -> Vec<HostSummary> {
        Vec::new()
    }

    fn mark_vault_dirty(&mut self) {}

    fn mark_vard_ssh_config_dirty(&mut self) {}
}

impl HostExplorerHost for FakeHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::SftpHost for FakeHost {
    fn drain_sftp_events(&mut self) -> Vec<app_kernel::SftpEvent> {
        Vec::new()
    }

    fn push_sftp_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_sftp_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::MetricsHost for FakeHost {
    fn drain_metrics_samples(&mut self) -> Vec<app_kernel::MetricsSample> {
        Vec::new()
    }

    fn focused_metrics_target(&self) -> Option<app_kernel::MetricsTarget> {
        None
    }

    fn queue_metrics_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_metrics_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::TunnelHost for FakeHost {
    fn drain_tunnel_events(&mut self) -> Vec<app_kernel::TunnelEvent> {
        Vec::new()
    }

    fn focused_tunnel_host(&self) -> Option<(app_kernel::HostId, String)> {
        None
    }

    fn push_tunnel_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_tunnel_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::SnippetsHost for FakeHost {
    fn snippet_pane_summaries(&self) -> Vec<PaneSummary> {
        vec![self.summary.clone()]
    }

    fn snippet_focused_pane(&self) -> Option<PaneId> {
        Some(self.owned_pane_id)
    }

    fn queue_snippet_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_snippet_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl TickHost for FakeHost {
    fn request_copy_last_command_output(&mut self, pane_id: PaneId) -> bool {
        let (reply, rx) = crossbeam_channel::bounded(1);
        self.pending_output = Some(rx);
        self.send_vt_control(pane_id, VtControl::CopyLastCommandOutput { reply })
    }

    fn drain_completed_last_command_outputs(&mut self) -> Vec<(PaneId, Option<String>)> {
        if let Some(Ok(text)) = self.pending_output.as_ref().map(Receiver::try_recv) {
            self.pending_output = None;
            vec![(self.owned_pane_id, text)]
        } else {
            vec![]
        }
    }

    fn send_vt_control(&mut self, pane_id: PaneId, ctrl: VtControl) -> bool {
        if pane_id != self.owned_pane_id {
            return false;
        }
        self.sent_vt_controls.push(ctrl);
        true
    }

    fn try_send_pty(&mut self, pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult {
        if pane_id != self.owned_pane_id {
            return PtySendResult::Disconnected;
        }
        if self.pty_send_mode == PtySendResult::Sent {
            self.sent_pty_outbounds.push(outbound);
        }
        self.pty_send_mode
    }

    fn request_copy_selection(&mut self, pane_id: PaneId, start: GridPos, end: GridPos) -> bool {
        if pane_id != self.owned_pane_id {
            return false;
        }
        let (tx, rx) = crossbeam_channel::bounded(1);
        self.sent_vt_controls.push(VtControl::CopySelection {
            start,
            end,
            reply: tx,
        });
        self.pending_copy_replies.push_back((pane_id, rx));
        true
    }

    fn drain_completed_copies(&mut self) -> Vec<(PaneId, String)> {
        let mut completed = Vec::new();
        let mut remaining = VecDeque::new();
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
        self.persist_dispatches += 1;
    }
}

#[test]
fn tick_ingest_swaps_snapshot_only_when_dirty_and_skips_when_hidden() {
    let pane = PaneId(1);
    let mut state = AppState::new(pane);
    let mut host = FakeHost::new(pane, Environment::Dev);
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    // Clean tick: checks dirty slot once, emits no snapshot update event.
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(host.snapshot_take_calls, 1);
    assert!(
        !host
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::PaneSnapshotUpdated { .. })),
        "clean tick must not emit snapshot updated event"
    );

    // Dirty tick with VT effect events: swaps snapshot and routes title + CWD deterministically.
    host.dirty_snapshot = Some(RenderSnapshot {
        cols: 90,
        rows: 30,
        scrollback_len: 120,
        ..RenderSnapshot::default()
    });
    host.pending_vt_events
        .push(VtEffectEvent::TitleChanged("prod-shell".into()));
    host.pending_vt_events
        .push(VtEffectEvent::CwdChanged("/etc/nginx".into()));
    host.pending_vt_events.push(VtEffectEvent::Bell);

    run_tick(&mut state, &mut host, &frame);

    assert_eq!(state.terminal(pane).unwrap().snapshot().cols, 90);
    assert_eq!(state.terminal(pane).unwrap().snapshot().rows, 30);
    assert_eq!(host.summary.title, "prod-shell");
    assert_eq!(host.summary.cwd.as_deref(), Some("/etc/nginx"));
    assert_eq!(state.terminal(pane).unwrap().bell_count(), 1);
    assert!(
        host.events
            .contains(&AppEvent::PaneSnapshotUpdated { pane_id: pane })
    );

    // Hide Pane: routes VtControl::SetVisible(false) and subsequent ticks skip snapshot polling.
    state.push_input(TickInput::SetVisible(false));
    run_tick(&mut state, &mut host, &frame);
    assert!(
        host.sent_vt_controls
            .iter()
            .any(|c| matches!(c, VtControl::SetVisible(false)))
    );

    let calls_before_hidden_tick = host.snapshot_take_calls;
    host.dirty_snapshot = Some(RenderSnapshot::default());
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(
        host.snapshot_take_calls, calls_before_hidden_tick,
        "hidden Pane must not poll take_dirty_snapshot during Ingest"
    );
}

#[test]
fn tick_derive_updates_environment_tokens_from_focused_pane() {
    let pane = PaneId(1);
    let mut state = AppState::new(pane);
    let mut host = FakeHost::new(pane, Environment::Dev);
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.active_tokens.badge_label, "DEV");

    host.summary.environment = Environment::Prod;
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.active_tokens.badge_label, "PROD");
}

#[test]
fn tick_react_routes_resize_scroll_keys_focus_and_debounced_persist() {
    let pane = PaneId(1);
    let mut state = AppState::new(pane);
    let mut host = FakeHost::new(pane, Environment::Dev);
    host.dirty_snapshot = Some(RenderSnapshot {
        cols: 80,
        rows: 24,
        scrollback_len: 50,
        ..RenderSnapshot::default()
    });

    // Queue viewport resize + Ctrl+C (must pass losslessly!) + Shift+PageUp (takes_from_pane!).
    state.push_input(TickInput::ViewportResized {
        width_pt: 840.0,
        height_pt: 450.0,
    });
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("c".into()),
        mods: TerminalModifiers::CTRL,
    });
    state.push_input(TickInput::Key {
        key: TerminalKey::PageUp,
        mods: TerminalModifiers::SHIFT,
    });

    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.1,
            dark: true,
        },
    );

    assert!(
        host.sent_vt_controls
            .iter()
            .any(|c| matches!(c, VtControl::Resize { .. })),
        "expected VtControl::Resize, got {:?}",
        host.sent_vt_controls
    );
    assert!(
        host.sent_pty_outbounds
            .iter()
            .any(|o| matches!(o, PtyOutbound::Resize { .. })),
        "expected PtyOutbound::Resize, got {:?}",
        host.sent_pty_outbounds
    );
    assert!(
        host.sent_pty_outbounds
            .contains(&PtyOutbound::Bytes(Bytes::from_static(b"\x03"))),
        "Ctrl+C must pass losslessly to PTY via try_send"
    );
    assert!(
        host.sent_vt_controls
            .iter()
            .any(|c| matches!(c, VtControl::SetScrollOffset(off) if *off > 0)),
        "Shift+PageUp must scroll into scrollback"
    );

    // Non-blocking bounded retry queue when PTY outbound channel is transiently full:
    // buffers without dropping and flushes FIFO once channel accepts writes again.
    host.pty_send_mode = PtySendResult::Full;
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("x".into()),
        mods: TerminalModifiers::NONE,
    });
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.2,
            dark: true,
        },
    );
    assert_eq!(state.pending_pty_outbound_len(), 1);
    assert_eq!(state.terminal(pane).unwrap().backpressure_drops(), 0);
    assert!(
        !host
            .events
            .contains(&AppEvent::PtyBackpressure { pane_id: pane }),
        "transient Full within bounded retry queue capacity must buffer instead of dropping"
    );

    // Recover: next tick flushes the queued byte non-blockingly in FIFO order.
    host.pty_send_mode = PtySendResult::Sent;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.21,
            dark: true,
        },
    );
    assert_eq!(state.pending_pty_outbound_len(), 0);
    assert!(
        host.sent_pty_outbounds
            .contains(&PtyOutbound::Bytes(Bytes::from_static(b"x"))),
        "buffered outbound bytes must flush non-blockingly once PTY channel accepts sends"
    );

    // Sustained Full past PENDING_PTY_OUTBOUND_CAPACITY drops excess and emits PtyBackpressure.
    host.pty_send_mode = PtySendResult::Full;
    for _ in 0..=PENDING_PTY_OUTBOUND_CAPACITY {
        state.push_input(TickInput::Key {
            key: TerminalKey::Text("y".into()),
            mods: TerminalModifiers::NONE,
        });
    }
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.22,
            dark: true,
        },
    );
    assert_eq!(
        state.pending_pty_outbound_len(),
        PENDING_PTY_OUTBOUND_CAPACITY
    );
    assert_eq!(state.terminal(pane).unwrap().backpressure_drops(), 1);
    assert!(
        host.events
            .contains(&AppEvent::PtyBackpressure { pane_id: pane }),
        "exceeding bounded outbound queue capacity must emit PtyBackpressure"
    );

    // Disconnected discards pending outbound bytes cleanly without counting as backpressure.
    host.pty_send_mode = PtySendResult::Disconnected;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.25,
            dark: true,
        },
    );
    assert_eq!(state.pending_pty_outbound_len(), 0);
    assert_eq!(
        state.terminal(pane).unwrap().backpressure_drops(),
        1,
        "Disconnected must discard pending outbound bytes without incrementing backpressure_drops"
    );
    assert!(
        host.events
            .contains(&AppEvent::PtyDisconnected { pane_id: pane })
    );

    // FocusPane to another Pane unfocuses this Pane without breaking owned-pane lookups,
    // and unfocused Panes must not forward regular keystrokes to PTY.
    host.pty_send_mode = PtySendResult::Sent;
    let pty_count_before_unfocus = host.sent_pty_outbounds.len();
    state.push_input(TickInput::Command(AppCommand::FocusPane(PaneId(99))));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.3,
            dark: true,
        },
    );
    assert!(!state.terminal(pane).unwrap().focused());
    assert_eq!(host.pane_summary(pane).map(|s| s.pane_id), Some(pane));

    state.push_input(TickInput::Key {
        key: TerminalKey::Text("z".into()),
        mods: TerminalModifiers::NONE,
    });
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.35,
            dark: true,
        },
    );
    assert_eq!(
        host.sent_pty_outbounds.len(),
        pty_count_before_unfocus,
        "unfocused Pane must not forward keystrokes to PTY"
    );

    // True 500ms debounce: a second resize at t=0.45 pushes the flush past t=0.70 until t=1.00.
    state.push_input(TickInput::ViewportResized {
        width_pt: 900.0,
        height_pt: 500.0,
    });
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.45,
            dark: true,
        },
    );
    assert_eq!(host.persist_dispatches, 0);

    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.70,
            dark: true,
        },
    );
    assert_eq!(
        host.persist_dispatches, 0,
        "debounce must reset on the t=0.45 dirty event and not flush at t=0.70"
    );

    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 1.00,
            dark: true,
        },
    );
    assert_eq!(host.persist_dispatches, 1);
}

#[test]
fn tick_react_enforces_whitelist_passthrough_bracketed_paste_ime_copy_and_hover_actions() {
    let pane = PaneId(1);
    let mut state = AppState::new(pane);
    let mut host = FakeHost::new(pane, Environment::Dev);
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    // Seed a snapshot with scrollback, bracketed paste enabled, and a row containing a URL.
    let url_row = ViewportRow {
        cells: "visit https://example.com/status"
            .chars()
            .map(|ch| Cell {
                text: ch.to_string(),
                width: CellWidth::Narrow,
                style: CellStyle::default(),
            })
            .collect(),
        wrapped: false,
    };
    host.dirty_snapshot = Some(RenderSnapshot {
        cols: 80,
        rows: 10,
        scrollback_len: 15,
        viewport_offset: 0,
        bracketed_paste_mode: true,
        grid: ViewportGrid {
            rows: vec![url_row],
            ..ViewportGrid::default()
        },
        ..RenderSnapshot::default()
    });
    run_tick(&mut state, &mut host, &frame);

    // 1. Ctrl+C and Ctrl+R MUST pass losslessly to PTY, while Ctrl+K (`takes_from_pane = true`)
    //    opens Quick Connect without leaking bytes to PTY (Issue #8).
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("c".into()),
        mods: TerminalModifiers::CTRL,
    });
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("r".into()),
        mods: TerminalModifiers::CTRL,
    });
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("k".into()),
        mods: TerminalModifiers::CTRL,
    });
    run_tick(&mut state, &mut host, &frame);

    assert_eq!(
        host.sent_pty_outbounds,
        vec![
            PtyOutbound::Bytes(Bytes::from_static(b"\x03")),
            PtyOutbound::Bytes(Bytes::from_static(b"\x12")),
        ],
        "Ctrl+C and Ctrl+R must pass losslessly to focused terminal PTY; Ctrl+K must not leak"
    );
    assert!(
        state.host_explorer.is_quick_connect_open(),
        "Ctrl+K must open Quick Connect modal even when terminal Pane is focused"
    );
    // Close Quick Connect before continuing terminal paste / IME checks below.
    state.push_input(TickInput::Key {
        key: TerminalKey::Escape,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame);
    assert!(!state.host_explorer.is_quick_connect_open());
    host.sent_pty_outbounds.clear();

    // 2. Multi-line paste in bracketed paste mode wraps in ESC[200~ ... ESC[201~.
    state.push_input(TickInput::Paste("cmd1\ncmd2".to_owned()));
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(
        host.sent_pty_outbounds,
        vec![PtyOutbound::Bytes(Bytes::from_static(
            b"\x1b[200~cmd1\ncmd2\x1b[201~"
        ))]
    );
    host.sent_pty_outbounds.clear();

    // 3. IME preedit displays without sending; IME commit clears preedit and emits UTF-8 bytes.
    state.push_input(TickInput::ImePreedit {
        text: "ceshi".to_owned(),
        cursor_range: Some((0, 5)),
    });
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(
        state
            .terminal(pane)
            .unwrap()
            .ime_preedit()
            .map(|p| p.text.as_str()),
        Some("ceshi")
    );
    assert!(host.sent_pty_outbounds.is_empty());

    state.push_input(TickInput::ImeCommit("测试".to_owned()));
    run_tick(&mut state, &mut host, &frame);
    assert!(state.terminal(pane).unwrap().ime_preedit().is_none());
    assert_eq!(
        host.sent_pty_outbounds,
        vec![PtyOutbound::Bytes(Bytes::from("测试"))]
    );
    host.sent_pty_outbounds.clear();

    // 4. Selection + Ctrl+Shift+C dispatches VtControl::CopySelection and drains reply non-blockingly.
    let (cell_w, cell_h) = state.terminal(pane).unwrap().cell_size();
    state.push_input(TickInput::PointerSelectStart {
        x_pt: 12.0 + 0.5 * cell_w,
        y_pt: 10.0 + 0.5 * cell_h,
    });
    state.push_input(TickInput::PointerSelectEnd {
        x_pt: 12.0 + 4.5 * cell_w,
        y_pt: 10.0 + 0.5 * cell_h,
        cancelled: false,
    });
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("c".into()),
        mods: TerminalModifiers {
            ctrl: true,
            shift: true,
            ..TerminalModifiers::NONE
        },
    });
    run_tick(&mut state, &mut host, &frame);

    // Simulate VT worker answering the non-blocking CopySelection reply channel.
    let mut replied = false;
    for ctrl in &host.sent_vt_controls {
        if let VtControl::CopySelection { start, end, reply } = ctrl {
            assert_eq!(*start, GridPos { row: 15, col: 0 });
            assert_eq!(*end, GridPos { row: 15, col: 4 });
            let _ = reply.try_send("visit".to_owned());
            replied = true;
        }
    }
    assert!(
        replied,
        "expected VtControl::CopySelection to be dispatched"
    );

    // Next tick Ingest drains the completed copy non-blockingly and emits ClipboardCopyReady.
    run_tick(&mut state, &mut host, &frame);
    assert!(
        host.events.contains(&AppEvent::ClipboardCopyReady {
            pane_id: pane,
            text: "visit".to_owned(),
        }),
        "expected ClipboardCopyReady after async VT copy completes, got {:?}",
        host.events
    );

    // 5. Ctrl+Shift+V (takes_from_pane = true) triggers ClipboardPasteRequested without sending PTY bytes.
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("v".into()),
        mods: TerminalModifiers {
            ctrl: true,
            shift: true,
            ..TerminalModifiers::NONE
        },
    });
    run_tick(&mut state, &mut host, &frame);
    assert!(
        host.events
            .contains(&AppEvent::ClipboardPasteRequested { pane_id: pane })
    );
    assert!(host.sent_pty_outbounds.is_empty());

    // 6. Hovering the URL and activating OpenUrl emits OpenExternalUrlRequested.
    state.push_input(TickInput::PointerHover {
        x_pt: 12.0 + 8.5 * cell_w,
        y_pt: 10.0 + 0.5 * cell_h,
    });
    state.push_input(TickInput::HoverLinkAction(HoverLinkAction::OpenUrl));
    run_tick(&mut state, &mut host, &frame);
    assert!(host.events.contains(&AppEvent::OpenExternalUrlRequested {
        url: "https://example.com/status".to_owned(),
    }));
}

#[test]
fn desktop_host_set_waker_triggers_immediate_wake_for_early_startup_events() {
    let host = DesktopHost::new(PaneId(1), "startup-race", Environment::Dev);
    let wakes = Arc::new(AtomicUsize::new(0));
    let wakes_clone = Arc::clone(&wakes);
    host.set_waker(Arc::new(move || {
        wakes_clone.fetch_add(1, Ordering::Relaxed);
    }));
    assert!(
        wakes.load(Ordering::Relaxed) >= 1,
        "DesktopHost::set_waker must wake once immediately after registration to avoid lost startup wakeups"
    );
}

#[test]
fn tick_react_routes_remote_mouse_events_viewport_origin_and_hover_card_state() {
    let pane = PaneId(1);
    let mut state = AppState::new(pane);
    let mut host = FakeHost::new(pane, Environment::Dev);
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    host.dirty_snapshot = Some(RenderSnapshot {
        cols: 80,
        rows: 24,
        is_alt_screen: true,
        mouse_mode: MouseModeState {
            tracking: MouseTrackingMode::AnyEvent,
            format: MouseEncodingFormat::Sgr,
            alternate_scroll: true,
        },
        ..RenderSnapshot::default()
    });
    run_tick(&mut state, &mut host, &frame);

    let (cell_w, cell_h) = state.terminal(pane).unwrap().cell_size();
    let x = 12.0 + 2.5 * cell_w; // col 2 -> 1-based 3
    let y = 10.0 + 1.5 * cell_h; // row 1 -> 1-based 2

    state.push_input(TickInput::ViewportOrigin {
        x_pt: 8.0,
        y_pt: 40.0,
    });
    state.push_input(TickInput::HoverCardHovered(false));
    state.push_input(TickInput::PointerDown {
        x_pt: x,
        y_pt: y,
        button: MouseButton::Left,
        mods: TerminalModifiers::NONE,
    });
    state.push_input(TickInput::PointerUp {
        x_pt: x,
        y_pt: y,
        button: MouseButton::Left,
        mods: TerminalModifiers::NONE,
        cancelled: false,
    });
    state.push_input(TickInput::Wheel {
        x_pt: x,
        y_pt: y,
        delta_lines: -1,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame);

    assert_eq!(
        host.sent_pty_outbounds,
        vec![
            PtyOutbound::Bytes(Bytes::from_static(b"\x1b[<0;3;2M")),
            PtyOutbound::Bytes(Bytes::from_static(b"\x1b[<0;3;2m")),
            PtyOutbound::Bytes(Bytes::from_static(b"\x1b[<65;3;2M")),
        ]
    );
}

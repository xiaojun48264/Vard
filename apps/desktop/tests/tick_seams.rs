use std::collections::VecDeque;

use app_kernel::{
    AppCommand, AppEvent, Environment, HostId, HostSummary, PaneId, PaneSummary, PtySendResult,
    TabId, TerminalHost, VaultHost, VaultLockState, VaultStatusProjection, VaultUnlockMode,
    WorkspaceHost, WorkspaceSummary,
};
use bytes::Bytes;
use vard_desktop::AppState;
use vard_desktop::tick::{FrameCtx, TickHost, TickInput, run_tick};
use vt_core::{
    PtyOutbound, RenderSnapshot, TerminalKey, TerminalModifiers, VtControl, VtEffectEvent,
};

struct FakeHost {
    owned_pane_id: PaneId,
    focused_pane_id: Option<PaneId>,
    summary: PaneSummary,
    dirty_snapshot: Option<RenderSnapshot>,
    snapshot_take_calls: usize,
    pending_vt_events: Vec<VtEffectEvent>,
    sent_vt_controls: Vec<VtControl>,
    sent_pty_outbounds: Vec<PtyOutbound>,
    pty_send_mode: PtySendResult,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
    layout_dirty: bool,
    persist_dispatches: usize,
}

impl FakeHost {
    fn new(pane_id: PaneId, environment: Environment) -> Self {
        Self {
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
            last_error: None,
        }
    }

    fn host_summaries(&self) -> Vec<HostSummary> {
        Vec::new()
    }

    fn mark_vault_dirty(&mut self) {}

    fn mark_vard_ssh_config_dirty(&mut self) {}
}

impl TickHost for FakeHost {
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

    assert_eq!(state.terminal.snapshot().cols, 90);
    assert_eq!(state.terminal.snapshot().rows, 30);
    assert_eq!(host.summary.title, "prod-shell");
    assert_eq!(host.summary.cwd.as_deref(), Some("/etc/nginx"));
    assert_eq!(state.terminal.bell_count(), 1);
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

    // Non-blocking backpressure when PTY outbound channel is full.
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
    assert!(
        host.events
            .contains(&AppEvent::PtyBackpressure { pane_id: pane }),
        "full outbound channel must never block and must emit PtyBackpressure"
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
    assert!(!state.terminal.focused());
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

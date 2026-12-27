use std::collections::VecDeque;

use app_kernel::{
    AppCommand, AppEvent, ChallengeId, Environment, HostExplorerHost, HostId, HostSummary, PaneId,
    PaneSummary, PtySendResult, TabId, TerminalHost, VaultHost, VaultLockState,
    VaultStatusProjection, VaultUnlockMode, WorkspaceHost, WorkspaceSummary,
};
use ssh_core::{AuthChallenge, AuthChallengeKind, AuthResponse, SshEvent, TransportSessionState};
use tokio::sync::oneshot;
use vard_desktop::AppState;
use vard_desktop::auth_dialog::AuthDialogAction;
use vard_desktop::tick::{FrameCtx, TickHost, TickInput, run_tick};
use vt_core::{
    GridPos, PtyOutbound, RenderSnapshot, TerminalKey, TerminalModifiers, VtControl, VtEffectEvent,
};

struct FakeSshHost {
    pane_id: PaneId,
    summary: PaneSummary,
    pending_challenges: Vec<AuthChallenge>,
    pending_ssh_events: Vec<SshEvent>,
    sent_pty_outbounds: Vec<PtyOutbound>,
    pty_send_mode: PtySendResult,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
}

impl FakeSshHost {
    fn new(pane_id: PaneId, host_id: HostId) -> Self {
        Self {
            pane_id,
            summary: PaneSummary {
                pane_id,
                tab_id: TabId(1),
                host_id,
                host_label: "prod-web-01".to_owned(),
                environment: Environment::Prod,
                title: "ssh".to_owned(),
                cwd: None,
                connected: false,
            },
            pending_challenges: Vec::new(),
            pending_ssh_events: Vec::new(),
            sent_pty_outbounds: Vec::new(),
            pty_send_mode: PtySendResult::Sent,
            commands: VecDeque::new(),
            events: Vec::new(),
        }
    }
}

impl TerminalHost for FakeSshHost {
    fn take_dirty_snapshot(&mut self, _pane_id: PaneId) -> Option<RenderSnapshot> {
        None
    }

    fn drain_vt_events(&mut self, _pane_id: PaneId) -> Vec<VtEffectEvent> {
        Vec::new()
    }

    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl WorkspaceHost for FakeSshHost {
    fn workspace_summary(&self) -> WorkspaceSummary {
        WorkspaceSummary {
            active_tab_id: self.summary.tab_id,
            focused_pane_id: Some(self.pane_id),
        }
    }

    fn focused_pane(&self) -> Option<PaneId> {
        Some(self.pane_id)
    }

    fn pane_summary(&self, pane_id: PaneId) -> Option<PaneSummary> {
        (pane_id == self.pane_id).then(|| self.summary.clone())
    }

    fn set_focused_pane(&mut self, _pane_id: PaneId) {}

    fn update_pane_title(&mut self, pane_id: PaneId, title: String) {
        if pane_id == self.pane_id {
            self.summary.title = title;
        }
    }

    fn update_pane_cwd(&mut self, pane_id: PaneId, cwd: String) {
        if pane_id == self.pane_id {
            self.summary.cwd = Some(cwd);
        }
    }

    fn mark_layout_dirty(&mut self) {}
}

impl VaultHost for FakeSshHost {
    fn prod_read_only_default(&self) -> bool {
        false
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

impl HostExplorerHost for FakeSshHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::SftpHost for FakeSshHost {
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

impl app_kernel::MetricsHost for FakeSshHost {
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

impl app_kernel::TunnelHost for FakeSshHost {
    fn drain_tunnel_events(&mut self) -> Vec<app_kernel::TunnelEvent> {
        Vec::new()
    }

    fn focused_tunnel_host(&self) -> Option<(HostId, String)> {
        None
    }

    fn push_tunnel_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_tunnel_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::SnippetsHost for FakeSshHost {
    fn snippet_pane_summaries(&self) -> Vec<PaneSummary> {
        vec![self.summary.clone()]
    }

    fn snippet_focused_pane(&self) -> Option<PaneId> {
        Some(self.pane_id)
    }

    fn queue_snippet_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_snippet_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl TickHost for FakeSshHost {
    fn send_vt_control(&mut self, _pane_id: PaneId, _ctrl: VtControl) -> bool {
        true
    }

    fn try_send_pty(&mut self, pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult {
        if pane_id != self.pane_id {
            return PtySendResult::Disconnected;
        }
        if self.pty_send_mode == PtySendResult::Sent {
            self.sent_pty_outbounds.push(outbound);
        }
        self.pty_send_mode
    }

    fn request_copy_selection(&mut self, _pane_id: PaneId, _start: GridPos, _end: GridPos) -> bool {
        false
    }

    fn drain_completed_copies(&mut self) -> Vec<(PaneId, String)> {
        Vec::new()
    }

    fn pop_command(&mut self) -> Option<AppCommand> {
        self.commands.pop_front()
    }

    fn take_layout_dirty(&mut self) -> bool {
        false
    }

    fn schedule_async_persist(&mut self) {}

    fn drain_auth_challenges(&mut self) -> Vec<AuthChallenge> {
        std::mem::take(&mut self.pending_challenges)
    }

    fn drain_ssh_events(&mut self) -> Vec<SshEvent> {
        std::mem::take(&mut self.pending_ssh_events)
    }

    fn set_pane_connected(&mut self, pane_id: PaneId, connected: bool) {
        if pane_id == self.pane_id {
            self.summary.connected = connected;
        }
    }
}

fn frame(t: f64) -> FrameCtx {
    FrameCtx {
        now_secs: t,
        dark: true,
    }
}

#[test]
fn auth_challenge_tofu_opens_modal_traps_pty_keys_and_replies_via_oneshot() {
    let pane = PaneId(1);
    let host_id = HostId(42);
    let mut state = AppState::new(pane);
    let mut host = FakeSshHost::new(pane, host_id);

    let (tx, mut rx) = oneshot::channel();
    host.pending_challenges.push(AuthChallenge {
        id: ChallengeId(1),
        host_id,
        kind: AuthChallengeKind::HostKeyTofu {
            fingerprint: "SHA256:abc123".to_owned(),
        },
        reply: tx,
    });

    run_tick(&mut state, &mut host, &frame(0.0));
    assert!(state.auth_dialog.is_open());
    assert_eq!(
        state.auth_dialog.active_kind(),
        Some(&AuthChallengeKind::HostKeyTofu {
            fingerprint: "SHA256:abc123".to_owned()
        })
    );

    // Typing while modal dialog is open must NOT leak to remote PTY!
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("x".into()),
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(0.1));
    assert!(
        host.sent_pty_outbounds.is_empty(),
        "keystrokes while AuthChallenge dialog is open must never leak to PTY"
    );

    // Accepting TOFU delivers AuthResponse::Accept and closes the dialog.
    state.push_input(TickInput::AuthDialog(AuthDialogAction::AcceptTofu));
    run_tick(&mut state, &mut host, &frame(0.2));
    assert!(!state.auth_dialog.is_open());
    assert_eq!(rx.try_recv().expect("TOFU reply"), AuthResponse::Accept);
}

#[test]
fn auth_challenge_mismatch_defaults_to_safe_reject_and_requires_two_step_override() {
    let pane = PaneId(1);
    let host_id = HostId(43);
    let mut state = AppState::new(pane);
    let mut host = FakeSshHost::new(pane, host_id);

    // 1. Pressing Enter on HostKeyMismatch must Reject safely (never override).
    let (tx1, mut rx1) = oneshot::channel();
    host.pending_challenges.push(AuthChallenge {
        id: ChallengeId(2),
        host_id,
        kind: AuthChallengeKind::HostKeyMismatch {
            expected: "SHA256:old".to_owned(),
            actual: "SHA256:new".to_owned(),
        },
        reply: tx1,
    });
    run_tick(&mut state, &mut host, &frame(0.0));

    // Plain AcceptTofu must be ignored on HostKeyMismatch.
    state.push_input(TickInput::AuthDialog(AuthDialogAction::AcceptTofu));
    run_tick(&mut state, &mut host, &frame(0.1));
    assert!(state.auth_dialog.is_open());
    assert!(rx1.try_recv().is_err());

    // Enter sends safe Reject.
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(0.2));
    assert!(!state.auth_dialog.is_open());
    assert_eq!(
        rx1.try_recv().expect("mismatch reject"),
        AuthResponse::Reject
    );

    // 2. Explicit two-step ArmMismatchOverride -> ConfirmMismatchOverride sends ConfirmHostKeyOverride.
    let (tx2, mut rx2) = oneshot::channel();
    host.pending_challenges.push(AuthChallenge {
        id: ChallengeId(3),
        host_id,
        kind: AuthChallengeKind::HostKeyMismatch {
            expected: "SHA256:old".to_owned(),
            actual: "SHA256:new".to_owned(),
        },
        reply: tx2,
    });
    run_tick(&mut state, &mut host, &frame(0.3));

    // Unarmed ConfirmMismatchOverride is ignored.
    state.push_input(TickInput::AuthDialog(
        AuthDialogAction::ConfirmMismatchOverride,
    ));
    run_tick(&mut state, &mut host, &frame(0.4));
    assert!(state.auth_dialog.is_open());

    state.push_input(TickInput::AuthDialog(AuthDialogAction::ArmMismatchOverride));
    run_tick(&mut state, &mut host, &frame(0.5));
    assert!(state.auth_dialog.mismatch_override_armed());

    state.push_input(TickInput::AuthDialog(
        AuthDialogAction::ConfirmMismatchOverride,
    ));
    run_tick(&mut state, &mut host, &frame(0.6));
    assert!(!state.auth_dialog.is_open());
    assert_eq!(
        rx2.try_recv().expect("mismatch override"),
        AuthResponse::ConfirmHostKeyOverride
    );
}

#[test]
fn auth_challenge_secret_input_cancel_for_host_and_nonblocking_pty_full_or_disconnected() {
    let pane = PaneId(1);
    let host_id = HostId(44);
    let mut state = AppState::new(pane);
    let mut host = FakeSshHost::new(pane, host_id);

    // 1. Passphrase typing + Backspace + Enter submits Secret without leaking to PTY.
    let (tx1, mut rx1) = oneshot::channel();
    host.pending_challenges.push(AuthChallenge {
        id: ChallengeId(4),
        host_id,
        kind: AuthChallengeKind::Passphrase {
            key_label: "id_ed25519".to_owned(),
        },
        reply: tx1,
    });
    run_tick(&mut state, &mut host, &frame(0.0));

    for ch in ["a", "b", "c"] {
        state.push_input(TickInput::Key {
            key: TerminalKey::Text(ch.into()),
            mods: TerminalModifiers::NONE,
        });
    }
    state.push_input(TickInput::Key {
        key: TerminalKey::Backspace,
        mods: TerminalModifiers::NONE,
    });
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("9".into()),
        mods: TerminalModifiers::NONE,
    });
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(0.1));

    assert!(host.sent_pty_outbounds.is_empty());
    assert_eq!(
        rx1.try_recv().expect("secret reply"),
        AuthResponse::Secret("ab9".to_owned())
    );

    // 2. CancelForHost drops the oneshot sender so handshake aborts cleanly.
    let (tx2, mut rx2) = oneshot::channel();
    host.pending_challenges.push(AuthChallenge {
        id: ChallengeId(5),
        host_id,
        kind: AuthChallengeKind::KeyboardInteractive {
            prompt: "OTP:".to_owned(),
        },
        reply: tx2,
    });
    run_tick(&mut state, &mut host, &frame(0.2));
    assert!(state.auth_dialog.is_open());

    state.push_input(TickInput::AuthDialog(AuthDialogAction::CancelForHost(
        host_id,
    )));
    run_tick(&mut state, &mut host, &frame(0.3));
    assert!(!state.auth_dialog.is_open());
    assert!(
        matches!(rx2.try_recv(), Err(oneshot::error::TryRecvError::Closed)),
        "CancelForHost must drop oneshot sender so handshake aborts immediately"
    );

    // 3. SSH lifecycle events update state + PaneSummary.connected.
    host.pending_ssh_events.push(SshEvent::StateChanged {
        host_id,
        state: TransportSessionState::Connected,
    });
    run_tick(&mut state, &mut host, &frame(0.4));
    assert_eq!(state.transport_state, TransportSessionState::Connected);
    assert!(host.summary.connected);

    // 4. Transient Full buffers without dropping; Disconnected discards pending bytes without
    //    counting as backpressure.
    host.pty_send_mode = PtySendResult::Full;
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("k".into()),
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(0.5));
    assert_eq!(state.pending_pty_outbound_len(), 1);
    assert_eq!(state.terminal(pane).unwrap().backpressure_drops(), 0);

    host.pty_send_mode = PtySendResult::Disconnected;
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("m".into()),
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(0.6));
    assert!(
        host.events
            .contains(&AppEvent::PtyDisconnected { pane_id: pane })
    );
    assert_eq!(state.pending_pty_outbound_len(), 0);
    assert_eq!(state.terminal(pane).unwrap().backpressure_drops(), 0);
}

#[test]
fn auth_dialog_accepts_paste_and_ime_commit_for_secrets_without_leaking_or_debug_exposure() {
    let pane = PaneId(1);
    let host_id = HostId(45);
    let mut state = AppState::new(pane);
    let mut host = FakeSshHost::new(pane, host_id);

    // 1. Passphrase dialog accepts Paste and ImeCommit, redacts Debug, and traps from PTY.
    let (tx1, mut rx1) = oneshot::channel();
    host.pending_challenges.push(AuthChallenge {
        id: ChallengeId(10),
        host_id,
        kind: AuthChallengeKind::Passphrase {
            key_label: "id_ed25519".to_owned(),
        },
        reply: tx1,
    });
    run_tick(&mut state, &mut host, &frame(0.0));

    state.push_input(TickInput::Paste("pasted-secret\n".to_owned()));
    state.push_input(TickInput::ImeCommit("-汉字".to_owned()));
    run_tick(&mut state, &mut host, &frame(0.1));

    assert!(
        host.sent_pty_outbounds.is_empty(),
        "Paste and ImeCommit while AuthDialog is open must never leak to PTY"
    );
    let dbg = format!("{:?}", state.auth_dialog);
    assert!(
        !dbg.contains("pasted-secret") && !dbg.contains("汉字"),
        "AuthDialogState Debug must redact secret_input, got: {dbg}"
    );

    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(0.2));
    assert_eq!(
        rx1.try_recv().expect("submitted secret"),
        AuthResponse::Secret("pasted-secret-汉字".to_owned())
    );

    // 2. HostKeyTofu does NOT accept secret text via Paste/ImeCommit, and still traps from PTY.
    let (tx2, _rx2) = oneshot::channel();
    host.pending_challenges.push(AuthChallenge {
        id: ChallengeId(11),
        host_id,
        kind: AuthChallengeKind::HostKeyTofu {
            fingerprint: "SHA256:xyz".to_owned(),
        },
        reply: tx2,
    });
    run_tick(&mut state, &mut host, &frame(0.3));

    state.push_input(TickInput::Paste("ignored".to_owned()));
    state.push_input(TickInput::ImeCommit("ignored".to_owned()));
    run_tick(&mut state, &mut host, &frame(0.4));
    assert_eq!(state.auth_dialog.secret_len(), 0);
    assert!(host.sent_pty_outbounds.is_empty());
}

struct MultiPaneFakeSshHost {
    layout: app_kernel::WorkspaceLayout,
    panes: std::collections::BTreeMap<PaneId, PaneSummary>,
    pending_ssh_events: Vec<SshEvent>,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
}

impl MultiPaneFakeSshHost {
    fn new() -> Self {
        let mut layout = app_kernel::WorkspaceLayout::single_pane(TabId(1), PaneId(1), "Tab 1");
        let split1 = layout
            .split_pane(PaneId(1), app_kernel::SplitAxis::Horizontal)
            .expect("split 1");
        let split2 = layout
            .split_pane(split1.new_pane_id, app_kernel::SplitAxis::Vertical)
            .expect("split 2");
        let p2 = split1.new_pane_id;
        let p3 = split2.new_pane_id;
        let _ = layout.focus_pane(PaneId(1));

        let mut panes = std::collections::BTreeMap::new();
        panes.insert(
            PaneId(1),
            PaneSummary {
                pane_id: PaneId(1),
                tab_id: TabId(1),
                host_id: HostId(10),
                host_label: "prod-a".to_owned(),
                environment: Environment::Prod,
                title: "connecting...".to_owned(),
                cwd: None,
                connected: false,
            },
        );
        panes.insert(
            p2,
            PaneSummary {
                pane_id: p2,
                tab_id: TabId(1),
                host_id: HostId(10),
                host_label: "prod-a".to_owned(),
                environment: Environment::Prod,
                title: "connecting...".to_owned(),
                cwd: None,
                connected: false,
            },
        );
        panes.insert(
            p3,
            PaneSummary {
                pane_id: p3,
                tab_id: TabId(1),
                host_id: HostId(20),
                host_label: "bg-host".to_owned(),
                environment: Environment::Dev,
                title: "connecting...".to_owned(),
                cwd: None,
                connected: false,
            },
        );
        Self {
            layout,
            panes,
            pending_ssh_events: Vec::new(),
            commands: VecDeque::new(),
            events: Vec::new(),
        }
    }
}

impl TerminalHost for MultiPaneFakeSshHost {
    fn take_dirty_snapshot(&mut self, _pane_id: PaneId) -> Option<RenderSnapshot> {
        None
    }
    fn drain_vt_events(&mut self, _pane_id: PaneId) -> Vec<VtEffectEvent> {
        Vec::new()
    }
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl WorkspaceHost for MultiPaneFakeSshHost {
    fn workspace_summary(&self) -> WorkspaceSummary {
        WorkspaceSummary {
            active_tab_id: self.layout.active_tab_id,
            focused_pane_id: self.layout.focused_pane_id,
        }
    }
    fn focused_pane(&self) -> Option<PaneId> {
        self.layout.focused_pane_id
    }
    fn pane_summary(&self, pane_id: PaneId) -> Option<PaneSummary> {
        self.panes.get(&pane_id).cloned()
    }
    fn set_focused_pane(&mut self, pane_id: PaneId) {
        let _ = self.layout.focus_pane(pane_id);
    }
    fn update_pane_title(&mut self, pane_id: PaneId, title: String) {
        if let Some(p) = self.panes.get_mut(&pane_id) {
            p.title = title;
        }
    }
    fn update_pane_cwd(&mut self, pane_id: PaneId, cwd: String) {
        if let Some(p) = self.panes.get_mut(&pane_id) {
            p.cwd = Some(cwd);
        }
    }
    fn mark_layout_dirty(&mut self) {}
    fn workspace_layout(&self) -> app_kernel::WorkspaceLayout {
        self.layout.clone()
    }
}

impl VaultHost for MultiPaneFakeSshHost {
    fn prod_read_only_default(&self) -> bool {
        false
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

impl HostExplorerHost for MultiPaneFakeSshHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::SftpHost for MultiPaneFakeSshHost {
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

impl app_kernel::MetricsHost for MultiPaneFakeSshHost {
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

impl app_kernel::TunnelHost for MultiPaneFakeSshHost {
    fn drain_tunnel_events(&mut self) -> Vec<app_kernel::TunnelEvent> {
        Vec::new()
    }
    fn focused_tunnel_host(&self) -> Option<(HostId, String)> {
        None
    }
    fn push_tunnel_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_tunnel_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::SnippetsHost for MultiPaneFakeSshHost {
    fn snippet_pane_summaries(&self) -> Vec<PaneSummary> {
        self.panes.values().cloned().collect()
    }
    fn snippet_focused_pane(&self) -> Option<PaneId> {
        self.layout.focused_pane_id
    }
    fn queue_snippet_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_snippet_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl TickHost for MultiPaneFakeSshHost {
    fn send_vt_control(&mut self, _pane_id: PaneId, _ctrl: VtControl) -> bool {
        true
    }
    fn try_send_pty(&mut self, _pane_id: PaneId, _outbound: PtyOutbound) -> PtySendResult {
        PtySendResult::Sent
    }
    fn request_copy_selection(&mut self, _pane_id: PaneId, _start: GridPos, _end: GridPos) -> bool {
        false
    }
    fn drain_completed_copies(&mut self) -> Vec<(PaneId, String)> {
        Vec::new()
    }
    fn pop_command(&mut self) -> Option<AppCommand> {
        self.commands.pop_front()
    }
    fn take_layout_dirty(&mut self) -> bool {
        false
    }
    fn schedule_async_persist(&mut self) {}
    fn drain_ssh_events(&mut self) -> Vec<SshEvent> {
        std::mem::take(&mut self.pending_ssh_events)
    }
    fn set_pane_connected(&mut self, pane_id: PaneId, connected: bool) {
        if let Some(p) = self.panes.get_mut(&pane_id) {
            p.connected = connected;
            if connected && p.title == "connecting..." {
                p.title = "ssh".to_owned();
            }
        }
    }
    fn set_host_connected(&mut self, host_id: HostId, fallback_pane: PaneId, connected: bool) {
        let mut any = false;
        for p in self.panes.values_mut() {
            if p.host_id == host_id {
                p.connected = connected;
                if connected && p.title == "connecting..." {
                    p.title = "ssh".to_owned();
                }
                any = true;
            }
        }
        if !any {
            self.set_pane_connected(fallback_pane, connected);
        }
    }
}

#[test]
fn multi_pane_channel_events_and_per_host_status_banner_stay_isolated() {
    let mut host = MultiPaneFakeSshHost::new();
    let pane_ids: Vec<PaneId> = host.panes.keys().copied().collect();
    let (p1, p2, p3) = (pane_ids[0], pane_ids[1], pane_ids[2]);
    let mut state = AppState::from_layout(&host.workspace_layout());

    // Open both pooled Panes on HostId(10).
    host.pending_ssh_events.push(SshEvent::ChannelOpened {
        host_id: HostId(10),
        pane_id: Some(p1),
    });
    host.pending_ssh_events.push(SshEvent::ChannelOpened {
        host_id: HostId(10),
        pane_id: Some(p2),
    });
    run_tick(&mut state, &mut host, &frame(0.1));
    assert!(host.panes[&p1].connected);
    assert!(host.panes[&p2].connected);
    assert_eq!(host.panes[&p2].title, "ssh");
    assert_eq!(state.transport_state, TransportSessionState::Connected);

    // Close ONLY p1's channel -> p1 disconnects while sibling p2 on same HostId(10) stays connected!
    host.pending_ssh_events.push(SshEvent::ChannelClosed {
        host_id: HostId(10),
        pane_id: Some(p1),
        exit_status: Some(0),
    });
    run_tick(&mut state, &mut host, &frame(0.2));
    assert!(!host.panes[&p1].connected);
    assert!(
        host.panes[&p2].connected,
        "closing sibling channel must NOT mark other Panes on same HostId disconnected"
    );

    // Focus p2 (HostId(10)) and emit a background error/disconnect on HostId(20) -> MUST NOT clobber banner!
    state.push_input(TickInput::Command(AppCommand::FocusPane(p2)));
    run_tick(&mut state, &mut host, &frame(0.3));
    host.pending_ssh_events.push(SshEvent::Error {
        host_id: HostId(20),
        message: "background host refused".to_owned(),
    });
    host.pending_ssh_events.push(SshEvent::StateChanged {
        host_id: HostId(20),
        state: TransportSessionState::Disconnected,
    });
    run_tick(&mut state, &mut host, &frame(0.4));
    assert_eq!(
        state.transport_state,
        TransportSessionState::Connected,
        "background host disconnect must not clobber focused Pane's transport_state"
    );
    assert_eq!(
        state.last_transport_error, None,
        "background host error must not clobber focused Pane's error banner"
    );

    // Switching focus to p3 (HostId(20)) immediately surfaces HostId(20)'s status & error!
    state.push_input(TickInput::Command(AppCommand::FocusPane(p3)));
    run_tick(&mut state, &mut host, &frame(0.5));
    assert_eq!(state.transport_state, TransportSessionState::Disconnected);
    assert_eq!(
        state.last_transport_error.as_deref(),
        Some("background host refused")
    );
}

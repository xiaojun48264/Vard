use std::collections::{BTreeMap, VecDeque};

use app_kernel::audit::{AuditKind, AuditRow};
use app_kernel::{
    AppCommand, AppEvent, CommandBatchSource, Environment, HostExplorerHost, HostId, HostSummary,
    MetricsHost, MetricsSample, MetricsTarget, PaneId, PaneSummary, PtySendResult, SftpEvent,
    SftpHost, SnippetSummary, SnippetsHost, TabId, TerminalHost, TunnelEvent, TunnelHost,
    VaultHost, VaultLockState, VaultStatusProjection, VaultUnlockMode, WorkspaceHost,
    WorkspaceSummary,
};
use bytes::Bytes;
use feature_terminal_surface::{TerminalSurfaceState, pane_readonly_btn_key};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use ssh_core::{AuthChallenge, AuthChallengeKind, AuthResponse};
use tokio::sync::oneshot;
use vard_desktop::auth_dialog::{
    AUTH_AGENT_SIGN_BOX_KEY, AUTH_AGENT_SIGN_ENV_BADGE_KEY, AUTH_AGENT_SIGN_ONCE_BTN_KEY,
    AUTH_AGENT_SIGN_REJECT_BTN_KEY, AUTH_AGENT_SIGN_SESSION_BTN_KEY, AUTH_DIALOG_PANEL_KEY,
    AuthDialogAction,
};
use vard_desktop::tick::{
    AppState, FrameCtx, PANE_TIMED_UNLOCK_DURATION_SECS, TickHost, TickInput, run_tick,
};
use vard_desktop::{DesktopApp, READONLY_STATUS_CUE_KEY, on_key, view};
use vt_core::{
    GridPos, PtyOutbound, RenderSnapshot, TerminalKey, TerminalModifiers, VtControl, VtEffectEvent,
};

struct FakeGuardHost {
    panes: BTreeMap<PaneId, PaneSummary>,
    focused: Option<PaneId>,
    prod_read_only_default: bool,
    vault_locked: bool,
    fleet_cancel_calls: usize,
    sftp_edit_close_calls: usize,
    handled_sftp_commands: Vec<AppCommand>,
    queued_sftp_events: Vec<SftpEvent>,
    sent_pty: Vec<(PaneId, PtyOutbound)>,
    sent_vt_controls: Vec<(PaneId, VtControl)>,
    copy_requests: Vec<(PaneId, GridPos, GridPos)>,
    metrics_sync: Vec<(bool, Option<PaneId>)>,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
    challenges: VecDeque<AuthChallenge>,
    audit_events: Vec<(HostId, AuditKind)>,
}

impl FakeGuardHost {
    fn single_prod() -> Self {
        let mut panes = BTreeMap::new();
        panes.insert(
            PaneId(1),
            PaneSummary {
                pane_id: PaneId(1),
                tab_id: TabId(1),
                host_id: HostId(10),
                host_label: "prod-db-01".to_owned(),
                environment: Environment::Prod,
                title: "bash".to_owned(),
                cwd: Some("/srv".to_owned()),
                connected: true,
            },
        );
        Self {
            panes,
            focused: Some(PaneId(1)),
            prod_read_only_default: true,
            vault_locked: false,
            fleet_cancel_calls: 0,
            sftp_edit_close_calls: 0,
            handled_sftp_commands: Vec::new(),
            queued_sftp_events: Vec::new(),
            sent_pty: Vec::new(),
            sent_vt_controls: Vec::new(),
            copy_requests: Vec::new(),
            metrics_sync: Vec::new(),
            commands: VecDeque::new(),
            events: Vec::new(),
            challenges: VecDeque::new(),
            audit_events: Vec::new(),
        }
    }

    fn prod_plus_dev() -> Self {
        let mut host = Self::single_prod();
        host.panes.insert(
            PaneId(2),
            PaneSummary {
                pane_id: PaneId(2),
                tab_id: TabId(1),
                host_id: HostId(20),
                host_label: "dev-api-01".to_owned(),
                environment: Environment::Dev,
                title: "bash".to_owned(),
                cwd: Some("/home/ops".to_owned()),
                connected: true,
            },
        );
        host
    }

    fn sent_pty_bytes(&self) -> Vec<(PaneId, Vec<u8>)> {
        self.sent_pty
            .iter()
            .filter_map(|(pane, outbound)| match outbound {
                PtyOutbound::Bytes(bytes) => Some((*pane, bytes.to_vec())),
                _ => None,
            })
            .collect()
    }
}

impl TerminalHost for FakeGuardHost {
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

impl WorkspaceHost for FakeGuardHost {
    fn workspace_summary(&self) -> WorkspaceSummary {
        WorkspaceSummary {
            active_tab_id: TabId(1),
            focused_pane_id: self.focused,
        }
    }
    fn focused_pane(&self) -> Option<PaneId> {
        self.focused
    }
    fn pane_summary(&self, pane_id: PaneId) -> Option<PaneSummary> {
        self.panes.get(&pane_id).cloned()
    }
    fn set_focused_pane(&mut self, pane_id: PaneId) {
        self.focused = Some(pane_id);
    }
    fn update_pane_title(&mut self, _pane_id: PaneId, _title: String) {}
    fn update_pane_cwd(&mut self, _pane_id: PaneId, _cwd: String) {}
    fn mark_layout_dirty(&mut self) {}
}

impl VaultHost for FakeGuardHost {
    fn vault_status(&self) -> VaultStatusProjection {
        VaultStatusProjection {
            lock_state: if self.vault_locked {
                VaultLockState::Locked {
                    mode: VaultUnlockMode::Argon2id,
                }
            } else {
                VaultLockState::Unlocked {
                    mode: VaultUnlockMode::Keyring,
                }
            },
            host_count: self.panes.len(),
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
    fn prod_read_only_default(&self) -> bool {
        self.prod_read_only_default
    }
    fn host_summaries(&self) -> Vec<HostSummary> {
        Vec::new()
    }
    fn snippet_summaries(&self) -> Vec<SnippetSummary> {
        Vec::new()
    }
    fn mark_vault_dirty(&mut self) {}
    fn mark_vard_ssh_config_dirty(&mut self) {}
}

impl HostExplorerHost for FakeGuardHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl SftpHost for FakeGuardHost {
    fn drain_sftp_events(&mut self) -> Vec<SftpEvent> {
        std::mem::take(&mut self.queued_sftp_events)
    }
    fn push_sftp_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_sftp_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl MetricsHost for FakeGuardHost {
    fn drain_metrics_samples(&mut self) -> Vec<MetricsSample> {
        Vec::new()
    }
    fn focused_metrics_target(&self) -> Option<MetricsTarget> {
        self.focused.and_then(|pane_id| {
            self.panes.get(&pane_id).map(|summary| MetricsTarget {
                pane_id,
                host_id: summary.host_id,
                host_label: summary.host_label.clone(),
            })
        })
    }
    fn queue_metrics_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_metrics_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl TunnelHost for FakeGuardHost {
    fn drain_tunnel_events(&mut self) -> Vec<TunnelEvent> {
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

impl SnippetsHost for FakeGuardHost {
    fn snippet_pane_summaries(&self) -> Vec<PaneSummary> {
        self.panes.values().cloned().collect()
    }
    fn snippet_focused_pane(&self) -> Option<PaneId> {
        self.focused
    }
    fn queue_snippet_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_snippet_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl TickHost for FakeGuardHost {
    fn send_vt_control(&mut self, pane_id: PaneId, ctrl: VtControl) -> bool {
        self.sent_vt_controls.push((pane_id, ctrl));
        true
    }
    fn try_send_pty(&mut self, pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult {
        self.sent_pty.push((pane_id, outbound));
        PtySendResult::Sent
    }
    fn request_copy_selection(&mut self, pane_id: PaneId, start: GridPos, end: GridPos) -> bool {
        self.copy_requests.push((pane_id, start, end));
        true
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
    fn sync_metrics_collection(&mut self, enabled: bool, target_pane: Option<PaneId>) {
        self.metrics_sync.push((enabled, target_pane));
    }
    fn drain_auth_challenges(&mut self) -> Vec<AuthChallenge> {
        self.challenges.drain(..).collect()
    }
    fn audit_event(&mut self, id: HostId, kind: AuditKind) {
        self.audit_events.push((id, kind));
    }
    fn cancel_fleet_runs(&mut self) -> bool {
        self.fleet_cancel_calls += 1;
        true
    }
    fn close_all_sftp_edit_sessions(&mut self) {
        self.sftp_edit_close_calls += 1;
    }
    fn handle_sftp_command(&mut self, cmd: AppCommand) -> bool {
        self.handled_sftp_commands.push(cmd);
        true
    }
    fn open_host_pane(
        &mut self,
        host_id: HostId,
        _target: app_kernel::OpenHostTarget,
    ) -> Result<vard_desktop::tick::OpenHostPaneOutcome, String> {
        let pane_id = PaneId(99);
        let tab_id = TabId(9);
        self.panes.insert(
            pane_id,
            PaneSummary {
                pane_id,
                tab_id,
                host_id,
                host_label: "prod-opened-fresh".to_owned(),
                environment: Environment::Prod,
                title: "bash".to_owned(),
                cwd: Some("/srv".to_owned()),
                connected: true,
            },
        );
        self.focused = Some(pane_id);
        Ok(vard_desktop::tick::OpenHostPaneOutcome {
            host_id,
            tab_id,
            pane_id,
            split_id: None,
            parent_pane_id: None,
            split_axis: None,
            created_tab: true,
            visibility: app_kernel::WorkspaceVisibilityDiff::default(),
        })
    }
}

fn frame(now_secs: f64) -> FrameCtx {
    FrameCtx {
        now_secs,
        dark: true,
    }
}

fn make_state() -> AppState {
    let mut state = AppState::new(PaneId(1));
    // Give the state terminal surfaces for sibling panes used by broadcast/read-only tests.
    state.terminals.insert(
        PaneId(2),
        TerminalSurfaceState::with_initial_state(PaneId(2), true, false),
    );
    state
}

#[test]
fn locked_pane_blocks_keys_paste_and_snippet_broadcasts_while_keeping_readonly_ops_responsive() {
    let mut host = FakeGuardHost::prod_plus_dev();
    let mut state = make_state();

    // First tick derives the prod default read-only lock for Pane 1; Pane 2 (dev) stays writable.
    run_tick(&mut state, &mut host, &frame(0.0));
    assert!(
        state.is_pane_read_only_locked(PaneId(1)),
        "prod Pane must default to read-only locked"
    );
    assert!(state.is_pane_write_locked(PaneId(1), 0.0));
    assert!(
        !state.is_pane_read_only_locked(PaneId(2)),
        "dev Pane must not be read-only locked by default"
    );

    // 1. Keyboard input is consumed with ZERO PTY bytes.
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("a".to_owned()),
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(1.0));
    assert!(
        host.sent_pty_bytes().is_empty(),
        "locked Pane must block keystrokes from reaching tx_pty_input"
    );
    assert!(state.last_key_handled());

    // Enter also sends zero bytes and must not open Danger Guard for a locked Pane.
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(1.1));
    assert!(host.sent_pty_bytes().is_empty());
    assert!(!state.danger_dialog.is_open());

    // 2. Clipboard paste is blocked with zero bytes.
    state.push_input(TickInput::Paste("rm -rf /\r".to_owned()));
    run_tick(&mut state, &mut host, &frame(1.2));
    assert!(
        host.sent_pty_bytes().is_empty(),
        "locked Pane must block clipboard paste writes"
    );
    assert!(!state.danger_dialog.is_open());

    // 3. IME commit is blocked with zero bytes.
    state.push_input(TickInput::ImeCommit("中文输入".to_owned()));
    run_tick(&mut state, &mut host, &frame(1.3));
    assert!(host.sent_pty_bytes().is_empty());

    // 4. Snippet broadcast skips the locked prod Pane and only writes to unlocked dev Pane 2.
    state.push_input(TickInput::Command(AppCommand::SendCommandBatch {
        targets: vec![PaneId(1), PaneId(2)],
        payload: Bytes::from_static(b"uptime\r"),
        source: CommandBatchSource::SnippetBroadcast,
    }));
    run_tick(&mut state, &mut host, &frame(2.0));
    assert_eq!(
        host.sent_pty_bytes(),
        vec![(PaneId(2), b"uptime\r".to_vec())],
        "Snippet broadcast must skip locked Pane 1 and still reach unlocked Pane 2"
    );
    assert!(host.events.iter().any(|event| matches!(
        event,
        AppEvent::CommandBatchDispatched { targets, skipped_targets, .. }
            if targets == &vec![PaneId(2)] && skipped_targets.contains(&PaneId(1))
    )));

    // Snippet single targeting only the locked Pane transmits zero bytes.
    host.sent_pty.clear();
    state.push_input(TickInput::Command(AppCommand::SendCommandBatch {
        targets: vec![PaneId(1)],
        payload: Bytes::from_static(b"id\r"),
        source: CommandBatchSource::SnippetSingle,
    }));
    run_tick(&mut state, &mut host, &frame(2.1));
    assert!(
        host.sent_pty_bytes().is_empty(),
        "Snippet single to locked Pane must transmit zero bytes"
    );

    // Direct SendPtyBytes defense-in-depth is also blocked for the locked Pane.
    state.push_input(TickInput::Command(AppCommand::SendPtyBytes {
        pane_id: PaneId(1),
        bytes: Bytes::from_static(b"x"),
    }));
    state.push_input(TickInput::Command(AppCommand::SendPtyBytes {
        pane_id: PaneId(2),
        bytes: Bytes::from_static(b"y"),
    }));
    run_tick(&mut state, &mut host, &frame(2.2));
    assert_eq!(host.sent_pty_bytes(), vec![(PaneId(2), b"y".to_vec())]);

    // 5. Read-only operations remain responsive: scrollback, copy, and metrics viewing.
    state.push_input(TickInput::Command(AppCommand::ScrollPane {
        pane_id: PaneId(1),
        offset_from_bottom: 42,
    }));
    state.push_input(TickInput::Command(AppCommand::CopySelection {
        pane_id: PaneId(1),
        start: GridPos { row: 0, col: 0 },
        end: GridPos { row: 0, col: 4 },
    }));
    state.push_input(TickInput::Command(AppCommand::SetMetricsEnabled(true)));
    run_tick(&mut state, &mut host, &frame(2.3));
    assert!(
        host.sent_vt_controls.iter().any(|(pane, ctrl)| {
            *pane == PaneId(1) && matches!(ctrl, VtControl::SetScrollOffset(42))
        }),
        "scrollback must remain responsive on a locked Pane"
    );
    assert_eq!(
        host.copy_requests.len(),
        1,
        "selection copy must remain responsive on a locked Pane"
    );
    assert!(
        host.metrics_sync.iter().any(|(enabled, _)| *enabled),
        "metrics viewing must remain responsive on a locked Pane"
    );

    // 6. Explicit unlock persists across derives and restores keyboard input.
    state.push_input(TickInput::Command(AppCommand::TogglePaneReadOnlyLock {
        pane_id: PaneId(1),
    }));
    run_tick(&mut state, &mut host, &frame(3.0));
    assert!(!state.is_pane_read_only_locked(PaneId(1)));
    run_tick(&mut state, &mut host, &frame(3.1));
    assert!(
        !state.is_pane_read_only_locked(PaneId(1)),
        "explicit unlock must not be overwritten by default-on derive"
    );
    host.sent_pty.clear();
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("b".to_owned()),
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(3.2));
    assert!(
        !host.sent_pty_bytes().is_empty(),
        "unlocked Pane must receive keystrokes again"
    );
}

#[test]
fn timed_write_unlock_counts_down_deterministically_and_relocks_on_expiry() {
    let mut host = FakeGuardHost::single_prod();
    let mut state = make_state();
    run_tick(&mut state, &mut host, &frame(10.0));
    assert!(state.is_pane_write_locked(PaneId(1), 10.0));

    // Timed unlock 10 minutes at t=10.0.
    state.push_input(TickInput::Command(AppCommand::TimedUnlockPaneWrites {
        pane_id: PaneId(1),
        duration_secs: PANE_TIMED_UNLOCK_DURATION_SECS,
    }));
    run_tick(&mut state, &mut host, &frame(10.0));
    assert_eq!(PANE_TIMED_UNLOCK_DURATION_SECS, 600);
    assert!(!state.is_pane_write_locked(PaneId(1), 10.0));
    assert_eq!(
        state.pane_unlock_countdown_secs(PaneId(1)),
        Some(600),
        "countdown must start at 10:00"
    );
    assert_eq!(
        state.pane_write_unlock_remaining(PaneId(1), 10.0),
        Some(600)
    );

    // Writes are allowed while timed unlock is active.
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("w".to_owned()),
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(11.0));
    assert!(!host.sent_pty_bytes().is_empty());
    host.sent_pty.clear();
    state.push_input(TickInput::Paste("echo ok\r".to_owned()));
    run_tick(&mut state, &mut host, &frame(11.1));
    assert!(!host.sent_pty_bytes().is_empty());
    host.sent_pty.clear();
    state.push_input(TickInput::Command(AppCommand::SendCommandBatch {
        targets: vec![PaneId(1)],
        payload: Bytes::from_static(b"snippet\r"),
        source: CommandBatchSource::SnippetSingle,
    }));
    run_tick(&mut state, &mut host, &frame(11.2));
    assert!(!host.sent_pty_bytes().is_empty());
    host.sent_pty.clear();

    // Deterministic countdown derived from FrameCtx.now_secs.
    run_tick(&mut state, &mut host, &frame(15.0));
    assert_eq!(state.pane_unlock_countdown_secs(PaneId(1)), Some(595));
    run_tick(&mut state, &mut host, &frame(15.1));
    assert_eq!(state.pane_unlock_countdown_secs(PaneId(1)), Some(595));
    run_tick(&mut state, &mut host, &frame(16.0));
    assert_eq!(state.pane_unlock_countdown_secs(PaneId(1)), Some(594));
    assert_eq!(
        state.pane_write_unlock_remaining(PaneId(1), 16.0),
        Some(594)
    );

    // Still writable 1 second before expiry.
    run_tick(&mut state, &mut host, &frame(609.0));
    assert_eq!(state.pane_unlock_countdown_secs(PaneId(1)), Some(1));
    assert!(!state.is_pane_write_locked(PaneId(1), 609.0));
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("z".to_owned()),
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(609.1));
    assert!(!host.sent_pty_bytes().is_empty());
    host.sent_pty.clear();

    // At t=610.0 the React phase expires the timed unlock and automatically restores read-only.
    let changed = run_tick(&mut state, &mut host, &frame(610.0));
    assert!(changed);
    assert!(
        state.is_pane_read_only_locked(PaneId(1)),
        "read-only lock must re-engage on expiry"
    );
    assert!(state.is_pane_write_locked(PaneId(1), 610.0));
    assert_eq!(state.pane_unlock_countdown_secs(PaneId(1)), None);

    // All write paths are blocked again after expiry.
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("q".to_owned()),
        mods: TerminalModifiers::NONE,
    });
    state.push_input(TickInput::Paste("pasted".to_owned()));
    state.push_input(TickInput::Command(AppCommand::SendCommandBatch {
        targets: vec![PaneId(1)],
        payload: Bytes::from_static(b"broadcast\r"),
        source: CommandBatchSource::SnippetBroadcast,
    }));
    run_tick(&mut state, &mut host, &frame(610.1));
    assert!(
        host.sent_pty_bytes().is_empty(),
        "expired timed unlock must block keys, paste, and Snippet broadcast again"
    );
}

#[test]
fn prod_default_lock_setting_controls_initial_lock_for_new_prod_panes() {
    let mut host = FakeGuardHost::single_prod();
    host.prod_read_only_default = false;
    let mut state = make_state();
    run_tick(&mut state, &mut host, &frame(0.0));
    assert!(
        !state.is_pane_read_only_locked(PaneId(1)),
        "disabling prod default lock must leave new prod Panes writable"
    );

    state.push_input(TickInput::Key {
        key: TerminalKey::Text("k".to_owned()),
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(1.0));
    assert!(!host.sent_pty_bytes().is_empty());

    // Enabling the setting again does not retroactively lock an already-initialized Pane.
    host.prod_read_only_default = true;
    run_tick(&mut state, &mut host, &frame(2.0));
    assert!(state.prod_read_only_default);
    assert!(
        !state.is_pane_read_only_locked(PaneId(1)),
        "toggling default policy must only affect newly opened Panes"
    );
}

fn agent_sign_challenge(
    host_id: HostId,
    fingerprint: &str,
    comment: Option<&str>,
) -> (AuthChallenge, oneshot::Receiver<AuthResponse>) {
    let (tx, rx) = oneshot::channel();
    (
        AuthChallenge {
            id: app_kernel::ChallengeId(700),
            host_id,
            kind: AuthChallengeKind::AgentSignRequest {
                key_fingerprint: fingerprint.to_owned(),
                key_comment: comment.map(str::to_owned),
            },
            reply: tx,
        },
        rx,
    )
}

#[test]
fn forward_agent_sign_confirmation_requires_explicit_approval_enter_never_approves_and_audits() {
    let mut host = FakeGuardHost::single_prod();
    let mut state = make_state();
    run_tick(&mut state, &mut host, &frame(0.0));

    // 1. Enter must NEVER auto-approve a forwarded SSH Agent sign request.
    let (challenge, mut rx) = agent_sign_challenge(HostId(10), "SHA256:abc123", Some("prod-key"));
    host.challenges.push_back(challenge);
    run_tick(&mut state, &mut host, &frame(1.0));
    assert!(state.auth_dialog.is_open());
    assert!(state.has_security_modal());
    assert!(state.has_blocking_modal());

    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::NONE,
    });
    state.push_input(TickInput::Paste("leak".to_owned()));
    state.push_input(TickInput::ImeCommit("leak".to_owned()));
    run_tick(&mut state, &mut host, &frame(1.1));
    assert!(
        rx.try_recv().is_err(),
        "Enter/paste/IME must not answer the agent sign challenge"
    );
    assert!(state.auth_dialog.is_open());
    assert!(host.sent_pty_bytes().is_empty());

    // Escape rejects safely and records a redacted rejection audit entry.
    state.push_input(TickInput::Key {
        key: TerminalKey::Escape,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(1.2));
    assert_eq!(rx.try_recv().ok(), Some(AuthResponse::Reject));
    assert!(!state.auth_dialog.is_open());
    assert_eq!(
        host.audit_events,
        vec![(HostId(10), AuditKind::AgentForwardRejected)]
    );

    // 2. Approve once -> AuthResponse::Accept + approved audit.
    let (challenge, mut rx) = agent_sign_challenge(HostId(10), "SHA256:abc123", None);
    host.challenges.push_back(challenge);
    run_tick(&mut state, &mut host, &frame(2.0));
    state.push_input(TickInput::AuthDialog(
        AuthDialogAction::ApproveAgentSignOnce,
    ));
    run_tick(&mut state, &mut host, &frame(2.1));
    assert_eq!(rx.try_recv().ok(), Some(AuthResponse::Accept));
    assert_eq!(
        host.audit_events.last(),
        Some(&(HostId(10), AuditKind::AgentForwardApproved))
    );

    // 3. Approve for session -> AuthResponse::ApproveSession + approved audit.
    let (challenge, mut rx) = agent_sign_challenge(HostId(10), "SHA256:def456", Some("deploy"));
    host.challenges.push_back(challenge);
    run_tick(&mut state, &mut host, &frame(3.0));
    state.push_input(TickInput::AuthDialog(
        AuthDialogAction::ApproveAgentSignSession,
    ));
    run_tick(&mut state, &mut host, &frame(3.1));
    assert_eq!(rx.try_recv().ok(), Some(AuthResponse::ApproveSession));
    assert_eq!(
        host.audit_events.last(),
        Some(&(HostId(10), AuditKind::AgentForwardApproved))
    );

    // 4. Audit rows carry only redacted host alias + closed schema metadata.
    let approved = AuditRow::new(
        1,
        "prod-db-01",
        Environment::Prod,
        AuditKind::AgentForwardApproved,
    );
    assert_eq!(approved.host(), "prod-db-01");
    assert_eq!(
        approved.summary(),
        AuditKind::AgentForwardApproved.summary()
    );
    let redacted = AuditRow::new(
        2,
        "password=hunter2",
        Environment::Prod,
        AuditKind::AgentForwardRejected,
    );
    assert_eq!(redacted.host(), "[已隐藏]");
    let json = serde_json::to_string(&redacted).expect("serialize audit row");
    assert!(
        !json.contains("hunter2") && !json.contains("SHA256:") && !json.contains("prod-key"),
        "audit log must never contain secrets, fingerprints, or key comments: {json}"
    );
}

#[test]
fn headless_prod_lock_indicator_and_agent_sign_dialog_render_expected_keys() {
    // Locked prod Pane shows the header read-only pill + footer status cue.
    let app = {
        let mut app = DesktopApp::new_loopback();
        app.host
            .set_pane_host_profile_for_test(PaneId(1), "prod-db-01", Environment::Prod);
        app.step_tick_for_test(0.0);
        app
    };
    let env = Env::new(true, 1.0);
    let mut rt = Runtime::new(app, view, (1140.0, 740.0), env);
    rt.frame(0.0);
    assert!(
        rt.presented(&pane_readonly_btn_key(PaneId(1))).is_some(),
        "locked Pane header must render read-only toggle/status pill"
    );
    assert!(
        rt.presented(READONLY_STATUS_CUE_KEY).is_some(),
        "footer must render read-only status cue"
    );

    // Timed unlock updates the header/footer countdown badge deterministically.
    rt.state
        .app_state
        .push_input(TickInput::Command(AppCommand::TimedUnlockPaneWrites {
            pane_id: PaneId(1),
            duration_secs: 600,
        }));
    rt.state.step_tick_for_test(5.0);
    rt.frame(5.0);
    assert!(rt.presented(&pane_readonly_btn_key(PaneId(1))).is_some());
    assert!(rt.presented(READONLY_STATUS_CUE_KEY).is_some());
    assert_eq!(
        rt.state
            .app_state
            .pane_write_unlock_remaining(PaneId(1), 5.0),
        Some(600)
    );

    // ForwardAgent sign confirmation dialog renders Host/Environment/fingerprint/comment + actions.
    let mut app = DesktopApp::new_loopback();
    app.host
        .set_pane_host_profile_for_test(PaneId(1), "prod-db-01", Environment::Prod);
    let host_id = app.host.summary().host_id;
    let (challenge, _rx) = agent_sign_challenge(
        host_id,
        "SHA256:9xK2AgentSignFingerprint",
        Some("prod-deploy"),
    );
    app.app_state.auth_dialog.enqueue(challenge);
    app.step_tick_for_test(0.0);
    let env = Env::new(true, 1.0);
    let mut rt = Runtime::new(app, view, (1140.0, 740.0), env);
    rt.on_key = Some(on_key);
    rt.frame(0.0);
    for key in [
        AUTH_DIALOG_PANEL_KEY,
        AUTH_AGENT_SIGN_BOX_KEY,
        AUTH_AGENT_SIGN_ENV_BADGE_KEY,
        AUTH_AGENT_SIGN_REJECT_BTN_KEY,
        AUTH_AGENT_SIGN_ONCE_BTN_KEY,
        AUTH_AGENT_SIGN_SESSION_BTN_KEY,
    ] {
        assert!(
            rt.presented(key).is_some(),
            "ForwardAgent confirmation dialog must render `{key}`"
        );
    }

    // Pressing Enter via Rune key handler must never auto-approve.
    rt.key(KeyEvent {
        key: Key::Enter,
        mods: Mods::NONE,
    });
    rt.frame(0.1);
    assert!(rt.state.app_state.auth_dialog.is_open());
    // Esc rejects safely.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    rt.frame(0.2);
    assert!(!rt.state.app_state.auth_dialog.is_open());
}

#[test]
fn toggle_lock_during_timed_unlock_relocks_and_closed_agent_challenge_auto_dismisses() {
    use tokio::sync::oneshot;

    let mut host = FakeGuardHost::single_prod();
    let mut state = AppState::new(PaneId(1));
    let pane_id = PaneId(1);
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 10.0,
            dark: true,
        },
    );
    assert!(state.is_pane_write_locked(pane_id, 10.0));

    // Timed unlock makes the pane temporarily writable with a live countdown.
    assert!(state.timed_unlock_pane_writes(pane_id, 10.0, 600));
    assert!(!state.is_pane_write_locked(pane_id, 20.0));
    assert!(state.pane_unlock_countdown_secs(pane_id).is_some());

    // Clicking the countdown badge dispatches TogglePaneReadOnlyLock -> must RE-LOCK immediately,
    // never permanently disable the read-only lock!
    state.push_input(TickInput::Command(AppCommand::TogglePaneReadOnlyLock {
        pane_id,
    }));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 25.0,
            dark: true,
        },
    );
    assert!(
        state.is_pane_write_locked(pane_id, 25.0),
        "toggling lock during timed unlock must immediately re-engage read-only lock"
    );
    assert_eq!(state.pane_unlock_countdown_secs(pane_id), None);

    // Expired ForwardAgent signing challenge (receiver dropped on timeout) auto-dismisses on
    // next Ingest and logs AgentForwardRejected rather than leaving a stale modal or false approval.
    let (tx, rx) = oneshot::channel();
    state.auth_dialog.enqueue(ssh_core::AuthChallenge {
        id: app_kernel::ChallengeId(909),
        host_id: HostId(10),
        kind: ssh_core::AuthChallengeKind::AgentSignRequest {
            key_fingerprint: "SHA256:expired-agent-key".to_owned(),
            key_comment: Some("ops@prod".to_owned()),
        },
        reply: tx,
    });
    assert!(state.auth_dialog.is_open());
    drop(rx);
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 30.0,
            dark: true,
        },
    );
    assert!(
        !state.auth_dialog.is_open(),
        "timed-out ForwardAgent challenge must auto-dismiss once its receiver closes"
    );
    assert_eq!(
        host.audit_events,
        vec![(HostId(10), AuditKind::AgentForwardRejected)],
        "expired ForwardAgent challenge must record AgentForwardRejected and never Approved"
    );
}

#[test]
fn locked_prod_pane_blocks_pty_signal_notifies_tail_follow_and_prioritizes_security_modal_escape() {
    let mut host = FakeGuardHost::single_prod();
    let mut state = make_state();
    run_tick(&mut state, &mut host, &frame(10.0));
    assert!(state.is_pane_write_locked(PaneId(1), 10.0));

    // 1. SendPtySignal must also be blocked while write-locked.
    host.sent_pty.clear();
    state.push_input(TickInput::Command(AppCommand::SendPtySignal {
        pane_id: PaneId(1),
        signal: vt_core::PtySignal::Int,
    }));
    run_tick(&mut state, &mut host, &frame(10.5));
    assert!(
        host.sent_pty.is_empty(),
        "SendPtySignal must be blocked on a write-locked Pane"
    );

    // 2. SftpTailFollow on a locked prod Pane must transmit zero bytes AND surface a warning toast.
    state.terminal_notice = None;
    state.push_input(TickInput::Command(AppCommand::SftpTailFollow {
        host_id: HostId(10),
        remote_path: "/var/log/app.log".to_owned(),
    }));
    run_tick(&mut state, &mut host, &frame(11.0));
    assert!(
        host.sent_pty.is_empty(),
        "SftpTailFollow on locked prod Pane must not transmit PTY bytes"
    );
    let notice = state
        .terminal_notice
        .as_ref()
        .expect("SftpTailFollow on locked prod Pane must show a user notice");
    assert!(notice.message.contains("只读锁定"));

    // 3. When both Settings and a security confirmation modal (AuthDialog) are open, Escape must
    //    dismiss the top-most security modal first and keep Settings open.
    state.shell_ui.settings_open = true;
    let (tx, _rx) = oneshot::channel();
    state.auth_dialog.enqueue(ssh_core::AuthChallenge {
        id: app_kernel::ChallengeId(910),
        host_id: HostId(10),
        kind: ssh_core::AuthChallengeKind::AgentSignRequest {
            key_fingerprint: "SHA256:esc-priority".to_owned(),
            key_comment: Some("ops@prod".to_owned()),
        },
        reply: tx,
    });
    assert!(state.auth_dialog.is_open());
    state.push_input(TickInput::Key {
        key: TerminalKey::Escape,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(12.0));
    assert!(
        !state.auth_dialog.is_open(),
        "Escape must close the active security modal first"
    );
    assert!(
        state.shell_ui.settings_open,
        "Settings modal underneath must remain open when Escape closes the top security dialog"
    );

    // 4. Non-security modals (e.g. adjacent_session / workspace_preset_modal) must ALSO yield
    //    Escape precedence to an open security modal (`auth_dialog`).
    state.shell_ui.settings_open = false;
    state.shell_ui.adjacent_session = Some(
        vard_desktop::adjacent_session::AdjacentSessionModalState::new(
            vard_desktop::adjacent_session::AdjacentSessionMode::Container,
        ),
    );
    let (tx2, _rx2) = oneshot::channel();
    state.auth_dialog.enqueue(ssh_core::AuthChallenge {
        id: app_kernel::ChallengeId(911),
        host_id: HostId(10),
        kind: ssh_core::AuthChallengeKind::AgentSignRequest {
            key_fingerprint: "SHA256:esc-priority-adj".to_owned(),
            key_comment: Some("ops@prod".to_owned()),
        },
        reply: tx2,
    });
    state.push_input(TickInput::Key {
        key: TerminalKey::Escape,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(12.5));
    assert!(
        !state.auth_dialog.is_open(),
        "Escape must reject top security AuthDialog before closing adjacent_session modal"
    );
    assert!(
        state.shell_ui.adjacent_session.is_some(),
        "adjacent_session modal underneath must stay open when Escape rejects AuthDialog"
    );
    state.shell_ui.adjacent_session = None;

    // 5. Paste and IME commits must NOT write into an obscured AuthDialog (Overlay 7b) when a
    //    higher security modal (`danger_dialog`, Overlay 8) is open on top.
    let (tx3, _rx3) = oneshot::channel();
    state.auth_dialog.enqueue(ssh_core::AuthChallenge {
        id: app_kernel::ChallengeId(912),
        host_id: HostId(10),
        kind: ssh_core::AuthChallengeKind::Passphrase {
            key_label: "ops-key".to_owned(),
        },
        reply: tx3,
    });
    let opened = state
        .danger_dialog
        .open(vard_desktop::danger_dialog::BlockedCommandBatch {
            targets: vec![PaneId(1)],
            skipped_targets: Vec::new(),
            payload: bytes::Bytes::from_static(b"rm -rf /tmp/demo\r"),
            source: app_kernel::CommandBatchSource::TerminalPaste,
            command_preview: "rm -rf /tmp/demo".to_owned(),
            rule_id: "rm-rf".to_owned(),
            severity: plugin_runtime::DangerSeverity::Critical,
            reason: "危险删除命令".to_owned(),
            matched_text: "rm -rf".to_owned(),
            affected_panes: vec![vard_desktop::danger_dialog::DangerTargetPane {
                pane_id: PaneId(1),
                host_id: HostId(10),
                host_label: "prod-db-01".to_owned(),
                environment: Environment::Prod,
                triggered: true,
            }],
        });
    assert!(opened);
    state.push_input(TickInput::Paste("leaked-paste".to_owned()));
    state.push_input(TickInput::ImeCommit("leaked-ime".to_owned()));
    run_tick(&mut state, &mut host, &frame(13.0));
    assert!(
        state.auth_dialog.secret_edit().text.is_empty(),
        "paste/IME must be trapped by DangerDialog instead of mutating obscured AuthDialog"
    );

    // 6. Visual z-order precedence on Escape: DangerDialog (8) > Fleet confirm (7c) >
    //    AuthDialog (7b) > PluginTrustDialog (7a).
    state.shell_ui.plugin_trust_dialog = Some(vard_desktop::ui_overlays::PluginTrustDialogState {
        plugin_id: "demo-plugin".to_owned(),
        plugin_name: "Demo".to_owned(),
        version: "1.0.0".to_owned(),
        description: "Demo log highlighter".to_owned(),
        entry_display: "demo/index.js".to_owned(),
        sha256: "abc123".to_owned(),
        previous_approved_sha256: None,
        capabilities: vec![app_kernel::PluginCapability::LogHighlighter],
        is_reapproval: false,
    });
    state.fleet_ui.pending_request = Some(ssh_core::FleetBatchRequest {
        command: "systemctl restart nginx".to_owned(),
        targets: Vec::new(),
        max_concurrency: 4,
        per_host_timeout: std::time::Duration::from_secs(30),
        output_limit: app_kernel::DEFAULT_FLEET_OUTPUT_LIMIT,
        preflight: app_kernel::FleetDangerPreflight::evaluate(
            "systemctl restart nginx",
            [("prod-db-01".to_owned(), Environment::Prod, false)],
        ),
    });
    // 1st Escape dismisses DangerDialog (layer 8) only.
    state.push_input(TickInput::Key {
        key: TerminalKey::Escape,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(13.5));
    assert!(!state.danger_dialog.is_open());
    assert!(state.fleet_ui.pending_request.is_some());
    assert!(state.auth_dialog.is_open());
    assert!(state.shell_ui.plugin_trust_dialog.is_some());

    // 2nd Escape dismisses Fleet confirm (layer 7c) only.
    state.push_input(TickInput::Key {
        key: TerminalKey::Escape,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(14.0));
    assert!(state.fleet_ui.pending_request.is_none());
    assert!(state.auth_dialog.is_open());
    assert!(state.shell_ui.plugin_trust_dialog.is_some());

    // 3rd Escape dismisses AuthDialog (layer 7b) only.
    state.push_input(TickInput::Key {
        key: TerminalKey::Escape,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(14.5));
    assert!(!state.auth_dialog.is_open());
    assert!(state.shell_ui.plugin_trust_dialog.is_some());

    // 4th Escape dismisses PluginTrustDialog (layer 7a).
    state.push_input(TickInput::Key {
        key: TerminalKey::Escape,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(15.0));
    assert!(state.shell_ui.plugin_trust_dialog.is_none());

    // 7. AgentSignRequest must exclusively trap Tab/Space so keyboard focus never triggers Approve,
    //    and DetachedKey must target only detached-visible modals without dismissing invisible
    //    main-window modals (like Fleet confirm or Settings).
    let (tx4, _rx4) = oneshot::channel();
    state.auth_dialog.enqueue(ssh_core::AuthChallenge {
        id: app_kernel::ChallengeId(913),
        host_id: HostId(10),
        kind: ssh_core::AuthChallengeKind::AgentSignRequest {
            key_fingerprint: "SHA256:trap-tab-space".to_owned(),
            key_comment: Some("ops@prod".to_owned()),
        },
        reply: tx4,
    });
    assert!(
        state
            .auth_dialog
            .handle_key(&TerminalKey::Tab, TerminalModifiers::NONE),
        "AgentSignRequest must trap Tab exclusively"
    );
    assert!(
        state
            .auth_dialog
            .handle_key(&TerminalKey::Text(" ".to_owned()), TerminalModifiers::NONE),
        "AgentSignRequest must trap Space exclusively"
    );
    assert!(state.auth_dialog.is_open());

    state.shell_ui.settings_open = true;
    state.fleet_ui.pending_request = Some(ssh_core::FleetBatchRequest {
        command: "systemctl status nginx".to_owned(),
        targets: Vec::new(),
        max_concurrency: 2,
        per_host_timeout: std::time::Duration::from_secs(30),
        output_limit: app_kernel::DEFAULT_FLEET_OUTPUT_LIMIT,
        preflight: app_kernel::FleetDangerPreflight::evaluate(
            "systemctl status nginx",
            [("prod-db-01".to_owned(), Environment::Prod, false)],
        ),
    });
    // Detached Escape dismisses visible AuthDialog, leaving invisible Fleet confirm & Settings intact.
    state.push_input(TickInput::DetachedKey {
        key: TerminalKey::Escape,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(15.5));
    assert!(!state.auth_dialog.is_open());
    assert!(
        state.fleet_ui.pending_request.is_some(),
        "detached Escape must never silently cancel invisible main-window Fleet confirm"
    );
    assert!(state.shell_ui.settings_open);

    // Another Detached Escape with no detached modal open must still leave invisible main modals intact.
    state.push_input(TickInput::DetachedKey {
        key: TerminalKey::Escape,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(16.0));
    assert!(state.fleet_ui.pending_request.is_some());
    assert!(state.shell_ui.settings_open);

    // 8. Overlay 9 context_menu must trap Paste and IME commits so neither obscured AuthDialog nor
    //    any background Pane receives input while a context menu is open.
    state.fleet_ui.pending_request = None;
    state.shell_ui.settings_open = false;
    let (tx5, _rx5) = oneshot::channel();
    state.auth_dialog.enqueue(ssh_core::AuthChallenge {
        id: app_kernel::ChallengeId(914),
        host_id: HostId(10),
        kind: ssh_core::AuthChallengeKind::Passphrase {
            key_label: "ctx-key".to_owned(),
        },
        reply: tx5,
    });
    state.shell_ui.context_menu = Some(vard_desktop::ui_overlays::ContextMenuState {
        x: 100.0,
        y: 100.0,
        items: Vec::new(),
    });
    assert!(
        state.has_escape_capturing_modal(),
        "Overlay 9 context_menu must be included in has_escape_capturing_modal()"
    );
    host.sent_pty.clear();
    state.push_input(TickInput::Paste("ctx-paste".to_owned()));
    state.push_input(TickInput::ImeCommit("ctx-ime".to_owned()));
    run_tick(&mut state, &mut host, &frame(16.5));
    assert!(
        state.auth_dialog.secret_edit().text.is_empty(),
        "context_menu must trap Paste/IME before obscured AuthDialog"
    );
    assert!(host.sent_pty.is_empty());

    // 9. Focused Fleet drawer input must trap Paste, IME, and Key events so text never leaks into
    //    a background Pane.
    state.shell_ui.context_menu = None;
    state
        .auth_dialog
        .apply_action(vard_desktop::auth_dialog::AuthDialogAction::Reject);
    state
        .fleet_ui
        .set_input_focused(vard_desktop::fleet_view::FleetFocusedInput::Command, true);
    host.sent_pty.clear();
    state.push_input(TickInput::Paste("fleet-paste".to_owned()));
    state.push_input(TickInput::ImeCommit("fleet-ime".to_owned()));
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("x".to_owned()),
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(17.0));
    assert!(
        host.sent_pty.is_empty(),
        "focused Fleet input must trap Paste, IME, and Key events"
    );

    // Clicking the terminal viewport must clear fleet_ui.focused_input so typing resumes cleanly.
    state.push_input(TickInput::PointerDown {
        x_pt: 20.0,
        y_pt: 20.0,
        button: vt_core::MouseButton::Left,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(17.5));
    assert!(
        !state.fleet_ui.captures_input(),
        "clicking terminal viewport must clear fleet_ui.focused_input"
    );
    assert!(
        app_kernel::sanitize_local_filename("CON .txt").starts_with('_'),
        "sanitize_local_filename must prefix spaced Windows reserved device names"
    );
}

#[test]
fn vault_lock_clears_auth_danger_sftp_host_editor_and_ai_popover() {
    let mut host = FakeGuardHost::single_prod();
    let mut state = AppState::new(PaneId(1));

    // Seed active + queued auth challenges with typed passphrase secret.
    let (tx_active, mut rx_active) = oneshot::channel();
    let (tx_queued, mut rx_queued) = oneshot::channel();
    state.auth_dialog.enqueue(ssh_core::AuthChallenge {
        id: app_kernel::ChallengeId(950),
        host_id: HostId(10),
        kind: ssh_core::AuthChallengeKind::Passphrase {
            key_label: "prod-key".to_owned(),
        },
        reply: tx_active,
    });
    state.auth_dialog.enqueue(ssh_core::AuthChallenge {
        id: app_kernel::ChallengeId(951),
        host_id: HostId(10),
        kind: ssh_core::AuthChallengeKind::Totp,
        reply: tx_queued,
    });
    state.auth_dialog.handle_paste("super-secret-passphrase");
    assert_eq!(
        state.auth_dialog.secret_len(),
        "super-secret-passphrase".len()
    );

    // Seed active Danger Guard modal.
    assert!(
        state
            .danger_dialog
            .open(vard_desktop::danger_dialog::BlockedCommandBatch {
                targets: vec![PaneId(1)],
                skipped_targets: Vec::new(),
                payload: bytes::Bytes::from_static(b"rm -rf /\r"),
                source: app_kernel::CommandBatchSource::TerminalEnter,
                command_preview: "rm -rf /".to_owned(),
                rule_id: "builtin.rm_rf_root".to_owned(),
                severity: plugin_runtime::DangerSeverity::Critical,
                reason: "destructive".to_owned(),
                matched_text: "rm -rf /".to_owned(),
                affected_panes: Vec::new(),
            })
    );

    // First tick binds SFTP active host to Pane 1 (HostId(10)).
    run_tick(&mut state, &mut host, &frame(19.0));

    // Seed SFTP preview and sync modals.
    assert!(state.sftp.react_quick_preview("/etc/secret.conf").is_some());
    assert!(
        state
            .sftp
            .react_open_sync_preview("/srv/app", "prod-api", true)
            .is_some()
    );
    assert!(state.sftp.react_download_dir_archive("/srv/logs").is_some());
    assert!(state.sftp.preview().is_some());
    assert!(state.sftp.sync_ui().is_some());
    assert!(state.sftp.archive().is_some());

    // Seed Host Editor modal with secret input.
    state.host_explorer.editor_mut().open_new(None);
    state.host_explorer.editor_mut().password = "db-root-pass".to_owned();
    state
        .host_explorer
        .editor_mut()
        .password_edit
        .replace_text("db-root-pass");
    assert!(state.host_explorer.is_editor_open());

    // Seed terminal inline AI popover with streamed response content.
    let surface = state.terminals.get_mut(&PaneId(1)).expect("pane 1 surface");
    surface.set_selection_for_scene(GridPos { row: 0, col: 0 }, GridPos { row: 0, col: 6 });
    surface.ai_popover_begin_request(app_kernel::AiSelectionMode::Explain);
    surface.ai_popover_push_delta("prod secret explanation");
    assert!(surface.ai_popover_visible());
    assert!(!surface.ai_popover_state().response.is_empty());

    // Seed Fleet results, Fleet command input, and ClientImport cached aliases.
    state
        .fleet_results
        .apply_result(app_kernel::FleetHostResult {
            host_id: HostId(10),
            host_label: "prod-db-01".to_owned(),
            environment: Environment::Prod,
            status: app_kernel::FleetRunStatus::Succeeded,
            exit_code: Some(0),
            elapsed_ms: 42,
            stdout: "prod-secret-output".to_owned(),
            stderr: String::new(),
            stdout_truncated: false,
            stderr_truncated: false,
        });
    state
        .fleet_ui
        .command_edit
        .replace_text("cat /etc/prod.env");
    state
        .shell_ui
        .client_import
        .set_existing_aliases(std::collections::HashSet::from(["prod-db-01".to_owned()]));

    // Transition Vault from Unlocked -> Locked and run one tick.
    host.vault_locked = true;
    run_tick(&mut state, &mut host, &frame(20.0));

    assert_eq!(
        host.fleet_cancel_calls, 1,
        "vault lock must cancel active Fleet batch runs immediately"
    );
    assert_eq!(
        host.sftp_edit_close_calls, 1,
        "vault lock must close active host-side SFTP safe-edit sessions"
    );
    assert!(
        state.sftp.archive().is_none(),
        "vault lock must clear SFTP archive download state"
    );
    assert!(
        host.handled_sftp_commands.iter().any(|cmd| matches!(
            cmd,
            AppCommand::SftpCancelArchiveDownload {
                host_id: HostId(10),
                remote_path
            } if remote_path == "/srv/logs"
        )),
        "vault lock must dispatch SftpCancelArchiveDownload for in-flight archive downloads on the same tick"
    );
    assert!(
        !sftp_core::SftpError::ChannelClosed("eof".to_owned())
            .user_message()
            .to_ascii_lowercase()
            .contains("russh"),
        "SftpError::user_message must stay Simplified Chinese without internal jargon"
    );
    assert!(
        state.fleet_results.rows().is_empty(),
        "vault lock must clear Fleet result outputs"
    );
    assert!(
        state.fleet_ui.command_edit.text.is_empty(),
        "vault lock must clear Fleet command input"
    );
    assert!(
        state.shell_ui.client_import.existing_aliases.is_empty(),
        "vault lock must clear ClientImport cached Vault aliases"
    );

    assert!(
        !state.auth_dialog.is_open(),
        "vault lock must close auth_dialog"
    );
    assert_eq!(
        state.auth_dialog.secret_len(),
        0,
        "vault lock must zeroize auth_dialog secret_input"
    );
    assert!(
        state.auth_dialog.secret_edit().text.is_empty(),
        "vault lock must clear auth_dialog secret_edit"
    );
    assert_eq!(
        rx_active.try_recv().ok(),
        Some(ssh_core::AuthResponse::Reject),
        "vault lock must reject active auth challenge"
    );
    assert_eq!(
        rx_queued.try_recv().ok(),
        Some(ssh_core::AuthResponse::Reject),
        "vault lock must reject queued auth challenge"
    );
    assert!(
        !state.danger_dialog.is_open(),
        "vault lock must clear pending danger_dialog"
    );
    assert!(
        state.sftp.preview().is_none(),
        "vault lock must close SFTP preview modal"
    );
    assert!(
        state.sftp.sync_ui().is_none(),
        "vault lock must close SFTP sync modal"
    );
    assert!(
        !state.host_explorer.is_editor_open(),
        "vault lock must close Host Editor modal"
    );
    assert!(
        state.host_explorer.editor_mut().password.is_empty(),
        "vault lock must zeroize Host Editor secret fields"
    );
    assert!(
        !state.terminals[&PaneId(1)].ai_popover_visible(),
        "vault lock must dismiss terminal inline AI popover"
    );
    assert!(
        state.terminals[&PaneId(1)]
            .ai_popover_state()
            .response
            .is_empty(),
        "vault lock must clear terminal inline AI popover response buffer"
    );
}

#[test]
fn freshly_opened_prod_pane_locks_on_first_tick_and_terminal_pane_paste_bypasses_drawer_focus() {
    // 1. M1: Opening a new prod Pane via AppCommand::OpenHostPane in phase_react must initialize
    //    its default read-only lock immediately before same-tick pending_inputs run (no frame-0
    //    fail-open leak).
    let mut host = FakeGuardHost::prod_plus_dev();
    let mut state = make_state();
    run_tick(&mut state, &mut host, &frame(0.0));
    host.sent_pty.clear();

    state.push_input(TickInput::Command(AppCommand::OpenHostPane {
        host_id: HostId(77),
        target: app_kernel::OpenHostTarget::NewTab,
    }));
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("a".to_owned()),
        mods: TerminalModifiers::NONE,
    });
    state.push_input(TickInput::TerminalPanePaste {
        pane_id: PaneId(99),
        text: "echo hi".to_owned(),
    });
    run_tick(&mut state, &mut host, &frame(1.0));

    assert!(
        state.is_pane_read_only_locked(PaneId(99)),
        "newly opened prod Pane must be read-only locked on the exact tick it opens"
    );
    assert!(
        host.sent_pty.is_empty(),
        "same-tick keystrokes and paste must never fail-open on a newly opened prod Pane"
    );

    // 2. M2: Explicit TerminalPanePaste (from right-click context menu "粘贴") must still deliver
    //    to an unlocked dev Pane even when right-drawer SFTP inline filter or Snippets input is
    //    currently focused.
    let mut dev_host = FakeGuardHost::prod_plus_dev();
    dev_host.focused = Some(PaneId(2));
    let mut dev_state = make_state();
    dev_state.push_input(TickInput::Command(AppCommand::FocusPane(PaneId(2))));
    run_tick(&mut dev_state, &mut dev_host, &frame(2.0));
    dev_host.sent_pty.clear();

    dev_state.sftp.set_filter_focused(true);
    dev_state.snippets.open_panel();
    dev_state.snippets.set_input_focused(true);
    assert!(dev_state.sftp.is_inline_input_capturing());
    assert!(dev_state.snippets.captures_input());

    dev_state.push_input(TickInput::TerminalPanePaste {
        pane_id: PaneId(2),
        text: "ls -la".to_owned(),
    });
    run_tick(&mut dev_state, &mut dev_host, &frame(2.5));
    let bytes = dev_host.sent_pty_bytes();
    assert_eq!(
        bytes.len(),
        1,
        "explicit TerminalPanePaste must reach focused unlocked dev Pane even with drawer input focused"
    );
    assert_eq!(bytes[0].0, PaneId(2));
    assert_eq!(bytes[0].1, b"ls -la");
}

#[test]
fn vault_lock_clears_sftp_context_and_blocks_post_lock_async_resurrection() {
    let mut host = FakeGuardHost::prod_plus_dev();
    let mut state = make_state();
    run_tick(&mut state, &mut host, &frame(0.0));

    // Seed SFTP state with an active host, entries, filter query, and an active transfer.
    host.queued_sftp_events
        .push(app_kernel::SftpEvent::DirectoryListed {
            host_id: HostId(10),
            path: "/etc/secrets".to_owned(),
            entries: vec![app_kernel::SftpEntry {
                name: "prod.env".to_owned(),
                path: "/etc/secrets/prod.env".to_owned(),
                kind: app_kernel::SftpEntryKind::File,
                size: 128,
                modified_epoch_secs: None,
                permissions: Some(0o600),
                symlink_target: None,
                symlink_target_is_dir: None,
                detected_type: None,
            }],
        });
    host.queued_sftp_events
        .push(app_kernel::SftpEvent::TransferUpdated(
            app_kernel::SftpTransferItem {
                id: app_kernel::SftpTransferId(55),
                host_id: HostId(10),
                direction: app_kernel::SftpTransferDirection::Download,
                local_path: std::path::PathBuf::from("prod.env"),
                remote_path: "/etc/secrets/prod.env".to_owned(),
                peer_host_id: None,
                peer_remote_path: None,
                bytes_transferred: 32,
                total_bytes: Some(128),
                resumed_from_offset: 0,
                status: app_kernel::SftpTransferStatus::Running,
                is_recursive: false,
                files_completed: 0,
                total_files: None,
                current_file: None,
            },
        ));
    run_tick(&mut state, &mut host, &frame(1.0));
    assert_eq!(state.sftp.active_host_id(), Some(HostId(10)));
    assert_eq!(state.sftp.current_path(), "/etc/secrets");
    assert!(!state.sftp.visible_entries().is_empty());
    assert_eq!(state.sftp.transfers().len(), 1);
    host.handled_sftp_commands.clear();

    // Lock the Vault AND simulate late in-flight SFTP events arriving on the exact lock tick.
    host.vault_locked = true;
    host.queued_sftp_events
        .push(app_kernel::SftpEvent::DirectoryListed {
            host_id: HostId(10),
            path: "/etc/secrets".to_owned(),
            entries: vec![app_kernel::SftpEntry {
                name: "late.env".to_owned(),
                path: "/etc/secrets/late.env".to_owned(),
                kind: app_kernel::SftpEntryKind::File,
                size: 64,
                modified_epoch_secs: None,
                permissions: Some(0o600),
                symlink_target: None,
                symlink_target_is_dir: None,
                detected_type: None,
            }],
        });
    run_tick(&mut state, &mut host, &frame(2.0));

    assert_eq!(state.sftp.active_host_id(), None);
    assert_eq!(state.sftp.current_path(), ".");
    assert!(state.sftp.visible_entries().is_empty());
    assert!(state.sftp.transfers().is_empty());
    assert!(
        host.handled_sftp_commands.iter().any(|cmd| matches!(
            cmd,
            AppCommand::SftpCancelTransfer {
                transfer_id: app_kernel::SftpTransferId(55)
            }
        )),
        "vault lock must cancel active SFTP transfers even while locked"
    );

    // Non-cancel SFTP commands (including SftpTailFollow & SftpRequestDelete) queued while locked
    // must be blocked by route_command.
    host.handled_sftp_commands.clear();
    host.sent_pty.clear();
    state.push_input(TickInput::Command(AppCommand::SftpRefresh {
        host_id: HostId(10),
        path: "/etc/secrets".to_owned(),
    }));
    state.push_input(TickInput::Command(AppCommand::SftpTailFollow {
        host_id: HostId(10),
        remote_path: "/var/log/app.log".to_owned(),
    }));
    state.push_input(TickInput::Command(AppCommand::SftpRequestDelete {
        host_id: HostId(10),
        path: "/etc/secrets/prod.env".to_owned(),
        is_dir: false,
    }));
    run_tick(&mut state, &mut host, &frame(3.0));
    assert!(
        host.handled_sftp_commands.is_empty(),
        "SftpRefresh must be blocked while Vault is locked"
    );
    assert!(
        host.sent_pty.is_empty(),
        "SftpTailFollow must be blocked while Vault is locked"
    );
    assert!(
        state.shell_ui.delete_confirm.is_none(),
        "SftpRequestDelete must be blocked while Vault is locked"
    );
}

#[test]
fn prod_adjacent_container_and_serial_panes_lock_by_default_and_ssh_errors_localize_cleanly() {
    let mut host = FakeGuardHost::single_prod();
    host.panes.insert(
        PaneId(11),
        PaneSummary {
            pane_id: PaneId(11),
            tab_id: TabId(1),
            host_id: app_kernel::CONTAINER_EXEC_HOST_ID,
            host_label: "k8s-prod-api".to_owned(),
            environment: Environment::Prod,
            title: "kubectl".to_owned(),
            cwd: None,
            connected: true,
        },
    );
    host.panes.insert(
        PaneId(12),
        PaneSummary {
            pane_id: PaneId(12),
            tab_id: TabId(1),
            host_id: app_kernel::SERIAL_CONSOLE_HOST_ID,
            host_label: "COM3 prod-switch".to_owned(),
            environment: Environment::Prod,
            title: "serial".to_owned(),
            cwd: None,
            connected: true,
        },
    );
    let mut state = make_state();
    run_tick(&mut state, &mut host, &frame(0.0));
    assert!(
        state.is_pane_read_only_locked(PaneId(11)),
        "Prod Container Exec pane must be read-only locked by default"
    );
    assert!(
        state.is_pane_read_only_locked(PaneId(12)),
        "Prod Serial Console pane must be read-only locked by default"
    );

    // Mixed CJK + raw English error (including CLI/RBAC/multi-word English phrases) must NOT pass
    // through raw English text.
    let mixed = ssh_core::SshError::PoolHandshakeFailed(
        "连接失败: connection refused (os error 111)".to_owned(),
    );
    let msg = mixed.user_message();
    assert!(!msg.to_ascii_lowercase().contains("os error"));
    assert!(!msg.to_ascii_lowercase().contains("connection refused"));

    let mixed_cli = ssh_core::SshError::LocalPty(
        "执行失败：Error from server (Forbidden): pods is forbidden".to_owned(),
    );
    let cli_msg = mixed_cli.user_message();
    assert!(!cli_msg.to_ascii_lowercase().contains("forbidden"));
    assert!(!cli_msg.to_ascii_lowercase().contains("error from server"));

    let tunnel_bind = ssh_core::SshError::Tunnel(
        "failed to bind local listener 127.0.0.1:8080: address already in use".to_owned(),
    );
    let tunnel_msg = tunnel_bind.user_message();
    assert!(tunnel_msg.contains("占用"));
    assert!(!tunnel_msg.to_ascii_lowercase().contains("bind"));

    let timeout_zh = ssh_core::localize_ssh_error_message("SSH keepalive timeout");
    assert!(timeout_zh.contains("超时"));
    assert!(!timeout_zh.to_ascii_lowercase().contains("timeout"));

    // Locked Vault must block mutating/remote commands (SendPtyBytes, TogglePaneReadOnlyLock,
    // OpenHostPane) via route_command allowlist.
    host.vault_locked = true;
    run_tick(&mut state, &mut host, &frame(1.0));
    host.sent_pty.clear();
    state.push_input(TickInput::Command(AppCommand::TogglePaneReadOnlyLock {
        pane_id: PaneId(1),
    }));
    state.push_input(TickInput::Command(AppCommand::SendPtyBytes {
        pane_id: PaneId(1),
        bytes: Bytes::from_static(b"whoami\n"),
    }));
    run_tick(&mut state, &mut host, &frame(2.0));
    assert!(
        state.is_pane_read_only_locked(PaneId(1)),
        "TogglePaneReadOnlyLock must be rejected while Vault is locked"
    );
    assert!(
        host.sent_pty.is_empty(),
        "SendPtyBytes must be rejected while Vault is locked"
    );
}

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
            lock_state: VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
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
        Vec::new()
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

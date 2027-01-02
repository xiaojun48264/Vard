use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;

use app_kernel::{
    AppCommand, AppEvent, CommandBatchSource, Environment, HostExplorerHost, HostId, HostSummary,
    MetricsHost, PaneId, PaneSummary, PtySendResult, SftpEntry, SftpEntryKind, SftpEvent, SftpHost,
    SftpSyncAction, SftpSyncEntry, SftpSyncPlan, SftpTargetContext, SnippetsHost, SplitAxis, TabId,
    TerminalHost, TunnelEvent, TunnelHost, VaultHost, VaultLockState, VaultStatusProjection,
    VaultUnlockMode, WorkspaceHost, WorkspaceLayout, WorkspaceSummary, build_tail_follow_command,
};
use feature_sftp_browser::{
    SFTP_PREVIEW_BODY_KEY, SFTP_PREVIEW_CLOSE_BTN_KEY, SFTP_PREVIEW_DIALOG_PANEL_KEY,
    SFTP_SYNC_CANCEL_BTN_KEY, SFTP_SYNC_DELETE_CONFIRM_CANCEL_BTN_KEY,
    SFTP_SYNC_DELETE_CONFIRM_OK_BTN_KEY, SFTP_SYNC_DELETE_CONFIRM_PANEL_KEY,
    SFTP_SYNC_DELETE_SWITCH_KEY, SFTP_SYNC_DIALOG_PANEL_KEY, SFTP_SYNC_DIFF_VIEW_KEY,
    SFTP_SYNC_DRY_RUN_BTN_KEY, SFTP_SYNC_EXECUTE_BTN_KEY, SFTP_SYNC_SUMMARY_KEY,
    sftp_sync_delete_path_key, sftp_sync_entry_key,
};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use vard_desktop::tick::{AppState, FrameCtx, TickHost, TickInput, run_tick};
use vard_desktop::ui_overlays::ContextMenuEntry;
use vard_desktop::{DesktopApp, SFTP_TOGGLE_BUTTON_KEY, on_key, view};
use vt_core::{
    GridPos, PtyOutbound, RenderSnapshot, TerminalKey, TerminalModifiers, VtControl, VtEffectEvent,
};

struct FakeSftpSyncHost {
    layout: WorkspaceLayout,
    panes: BTreeMap<PaneId, PaneSummary>,
    vt_events: BTreeMap<PaneId, Vec<VtEffectEvent>>,
    sftp_events: Vec<SftpEvent>,
    commands: VecDeque<AppCommand>,
    handled_sftp_commands: Vec<AppCommand>,
    pty_outbound: Vec<(PaneId, PtyOutbound)>,
    vt_controls: Vec<(PaneId, VtControl)>,
    events: Vec<AppEvent>,
}

impl FakeSftpSyncHost {
    fn dev_and_prod_split() -> Self {
        let mut layout = WorkspaceLayout::single_pane(TabId(1), PaneId(1), "Workspace");
        let split = layout
            .split_pane(PaneId(1), SplitAxis::Horizontal)
            .expect("split pane");
        layout.focus_pane(PaneId(1));
        let mut panes = BTreeMap::new();
        panes.insert(
            PaneId(1),
            PaneSummary {
                pane_id: PaneId(1),
                tab_id: TabId(1),
                host_id: HostId(101),
                host_label: "dev-box".to_owned(),
                environment: Environment::Dev,
                title: "dev".to_owned(),
                cwd: Some("/home/dev".to_owned()),
                connected: true,
            },
        );
        panes.insert(
            split.new_pane_id,
            PaneSummary {
                pane_id: split.new_pane_id,
                tab_id: TabId(1),
                host_id: HostId(202),
                host_label: "prod-api".to_owned(),
                environment: Environment::Prod,
                title: "prod".to_owned(),
                cwd: Some("/srv/prod-api".to_owned()),
                connected: true,
            },
        );
        Self {
            layout,
            panes,
            vt_events: BTreeMap::new(),
            sftp_events: Vec::new(),
            commands: VecDeque::new(),
            handled_sftp_commands: Vec::new(),
            pty_outbound: Vec::new(),
            vt_controls: Vec::new(),
            events: Vec::new(),
        }
    }

    fn pty_bytes(&self) -> Vec<(PaneId, Vec<u8>)> {
        self.pty_outbound
            .iter()
            .filter_map(|(pane, out)| match out {
                PtyOutbound::Bytes(bytes) => Some((*pane, bytes.to_vec())),
                _ => None,
            })
            .collect()
    }
}

impl TerminalHost for FakeSftpSyncHost {
    fn take_dirty_snapshot(&mut self, _pane_id: PaneId) -> Option<RenderSnapshot> {
        None
    }
    fn drain_vt_events(&mut self, pane_id: PaneId) -> Vec<VtEffectEvent> {
        self.vt_events.remove(&pane_id).unwrap_or_default()
    }
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl WorkspaceHost for FakeSftpSyncHost {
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
    fn workspace_layout(&self) -> WorkspaceLayout {
        self.layout.clone()
    }
}

impl VaultHost for FakeSftpSyncHost {
    fn vault_status(&self) -> VaultStatusProjection {
        VaultStatusProjection {
            lock_state: VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            },
            host_count: 2,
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

impl HostExplorerHost for FakeSftpSyncHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl SftpHost for FakeSftpSyncHost {
    fn drain_sftp_events(&mut self) -> Vec<SftpEvent> {
        std::mem::take(&mut self.sftp_events)
    }
    fn push_sftp_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_sftp_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl MetricsHost for FakeSftpSyncHost {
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

impl TunnelHost for FakeSftpSyncHost {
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

impl SnippetsHost for FakeSftpSyncHost {
    fn snippet_pane_summaries(&self) -> Vec<PaneSummary> {
        self.panes.values().cloned().collect()
    }
    fn snippet_focused_pane(&self) -> Option<PaneId> {
        self.focused_pane()
    }
    fn queue_snippet_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_snippet_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl TickHost for FakeSftpSyncHost {
    fn send_vt_control(&mut self, pane_id: PaneId, ctrl: VtControl) -> bool {
        self.vt_controls.push((pane_id, ctrl));
        true
    }
    fn try_send_pty(&mut self, pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult {
        self.pty_outbound.push((pane_id, outbound));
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
    fn handle_sftp_command(&mut self, cmd: AppCommand) -> bool {
        self.handled_sftp_commands.push(cmd);
        true
    }
}

fn sample_sync_plan(local_root: PathBuf, remote_root: &str) -> SftpSyncPlan {
    SftpSyncPlan {
        direction: app_kernel::SftpSyncDirection::LocalToRemote,
        local_root: local_root.clone(),
        remote_root: remote_root.to_owned(),
        entries: vec![
            SftpSyncEntry {
                relative_path: "added.txt".to_owned(),
                action: SftpSyncAction::Add,
                local_path: Some(local_root.join("added.txt")),
                remote_path: format!("{remote_root}/added.txt"),
                local_size: Some(12),
                remote_size: None,
                local_mtime_epoch_secs: Some(1_700_000_000),
                remote_mtime_epoch_secs: None,
            },
            SftpSyncEntry {
                relative_path: "app.conf".to_owned(),
                action: SftpSyncAction::Overwrite,
                local_path: Some(local_root.join("app.conf")),
                remote_path: format!("{remote_root}/app.conf"),
                local_size: Some(24),
                remote_size: Some(20),
                local_mtime_epoch_secs: Some(1_700_000_010),
                remote_mtime_epoch_secs: Some(1_700_000_000),
            },
            SftpSyncEntry {
                relative_path: "extra.log".to_owned(),
                action: SftpSyncAction::DeleteExtraneous,
                local_path: None,
                remote_path: format!("{remote_root}/extra.log"),
                local_size: None,
                remote_size: Some(64),
                local_mtime_epoch_secs: None,
                remote_mtime_epoch_secs: Some(1_700_000_000),
            },
            SftpSyncEntry {
                relative_path: "same.txt".to_owned(),
                action: SftpSyncAction::Unchanged,
                local_path: Some(local_root.join("same.txt")),
                remote_path: format!("{remote_root}/same.txt"),
                local_size: Some(5),
                remote_size: Some(5),
                local_mtime_epoch_secs: Some(1_700_000_000),
                remote_mtime_epoch_secs: Some(1_700_000_000),
            },
        ],
    }
}

#[test]
fn prod_sync_route_forces_delete_off_until_second_step_confirmation_and_traps_modal_input() {
    let mut host = FakeSftpSyncHost::dev_and_prod_split();
    let mut state = AppState::from_layout(&host.layout);
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };
    run_tick(&mut state, &mut host, &frame);
    host.handled_sftp_commands.clear();

    // Focus prod pane 2 (Host 202, prod-api, /srv/prod-api); next Derive projects SFTP target.
    state.push_input(TickInput::Command(AppCommand::FocusPane(PaneId(2))));
    run_tick(&mut state, &mut host, &frame);
    run_tick(&mut state, &mut host, &frame);
    host.handled_sftp_commands.clear();
    assert_eq!(state.sftp.active_host_id(), Some(HostId(202)));

    // Open pre-flight sync preview (UI action path) and tick the compute command.
    let open_cmd = state
        .sftp
        .react_open_sync_preview("/srv/prod-api", "prod-api", true)
        .expect("sync preview command");
    let AppCommand::SftpComputeSyncPlan {
        host_id,
        local_root,
        remote_root,
        ..
    } = open_cmd.clone()
    else {
        panic!("expected compute command");
    };
    state.push_input(TickInput::Command(open_cmd.clone()));
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(host.handled_sftp_commands, vec![open_cmd]);

    // Plan arrives via Phase 1 ingest with a DeleteExtraneous entry; prod delete stays OFF.
    let plan = sample_sync_plan(local_root.clone(), &remote_root);
    host.sftp_events
        .push(SftpEvent::SyncPlanReady { host_id, plan });
    run_tick(&mut state, &mut host, &frame);
    assert!(!state.sftp.sync_ui().unwrap().include_delete);
    assert!(!state.sftp.sync_ui().unwrap().delete_confirmed);
    assert!(state.has_blocking_modal());
    assert!(!state.has_security_modal());
    host.handled_sftp_commands.clear();

    // A stale/malicious command requesting delete on prod is rewritten to include_delete=false.
    state.push_input(TickInput::Command(AppCommand::SftpExecuteSyncPlan {
        host_id,
        direction: app_kernel::SftpSyncDirection::LocalToRemote,
        local_root: local_root.clone(),
        remote_root: remote_root.clone(),
        include_delete: true,
        confirmed_delete_paths: Some(vec![format!("{remote_root}/extra.log")]),
        dry_run: false,
    }));
    run_tick(&mut state, &mut host, &frame);
    match host.handled_sftp_commands.pop() {
        Some(AppCommand::SftpExecuteSyncPlan {
            include_delete,
            confirmed_delete_paths,
            ..
        }) => {
            assert!(
                !include_delete,
                "prod route must force delete OFF before confirmation"
            );
            assert!(confirmed_delete_paths.is_none());
        }
        other => panic!("expected execute sync command, got {other:?}"),
    }

    // Simulate completion so UI is idle again.
    host.sftp_events.push(SftpEvent::SyncExecuted {
        host_id,
        report: app_kernel::SftpSyncReport {
            dry_run: false,
            include_delete: false,
            added: 1,
            overwritten: 1,
            deleted: 0,
            unchanged: 1,
            bytes_transferred: 36,
        },
    });
    run_tick(&mut state, &mut host, &frame);

    // First toggle opens second-step strong confirmation (now a security modal at Overlay 10b).
    assert!(state.sftp.react_sync_toggle_delete());
    assert!(state.sftp.is_sync_delete_confirm_open());
    assert!(state.has_security_modal());
    assert!(!state.sftp.sync_ui().unwrap().include_delete);

    // Overlay 10b must consume Escape BEFORE lower modals (such as Settings or adjacent_session).
    state.shell_ui.settings_open = true;
    host.pty_outbound.clear();
    for key in [
        TerminalKey::Enter,
        TerminalKey::Text("y".to_owned()),
        TerminalKey::Escape,
    ] {
        state.push_input(TickInput::Key {
            key,
            mods: TerminalModifiers::default(),
        });
        run_tick(&mut state, &mut host, &frame);
    }
    assert!(!state.sftp.is_sync_delete_confirm_open());
    assert!(
        state.shell_ui.settings_open,
        "Escape must close Overlay 10b sync delete confirm before dismissing lower Settings modal"
    );
    state.shell_ui.settings_open = false;
    assert!(!state.sftp.sync_ui().unwrap().include_delete);
    assert!(!state.sftp.sync_ui().unwrap().delete_confirmed);
    assert!(host.pty_bytes().is_empty());

    // Toggle again, then send Enter while dialog open -> still open and delete still off.
    assert!(state.sftp.react_sync_toggle_delete());
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::default(),
    });
    state.push_input(TickInput::Paste("rm -rf /".to_owned()));
    state.push_input(TickInput::ImeCommit("rm -rf /".to_owned()));
    run_tick(&mut state, &mut host, &frame);
    assert!(
        state.sftp.is_sync_delete_confirm_open(),
        "Enter must never confirm prod delete"
    );
    assert!(!state.sftp.sync_ui().unwrap().include_delete);
    assert!(
        host.pty_bytes().is_empty(),
        "no paste/IME bytes may leak while confirm modal open"
    );

    // Explicit second-step confirmation button path enables delete, then route forwards true.
    assert!(state.sftp.confirm_sync_delete());
    assert!(!state.sftp.is_sync_delete_confirm_open());
    assert!(state.sftp.sync_ui().unwrap().include_delete);
    let preview_delete_paths = state
        .sftp
        .sync_ui()
        .unwrap()
        .plan
        .as_ref()
        .expect("preview plan")
        .delete_paths();
    host.handled_sftp_commands.clear();

    // Confirmed prod delete with a mismatched path list must still be forced off.
    state.push_input(TickInput::Command(AppCommand::SftpExecuteSyncPlan {
        host_id,
        direction: app_kernel::SftpSyncDirection::LocalToRemote,
        local_root: local_root.clone(),
        remote_root: remote_root.clone(),
        include_delete: true,
        confirmed_delete_paths: Some(vec![format!("{remote_root}/unlisted.log")]),
        dry_run: false,
    }));
    run_tick(&mut state, &mut host, &frame);
    match host.handled_sftp_commands.pop() {
        Some(AppCommand::SftpExecuteSyncPlan {
            include_delete,
            confirmed_delete_paths,
            ..
        }) => {
            assert!(!include_delete);
            assert!(confirmed_delete_paths.is_none());
        }
        other => panic!("expected execute sync command, got {other:?}"),
    }

    // Exact previewed delete paths are forwarded after explicit confirmation.
    state.push_input(TickInput::Command(AppCommand::SftpExecuteSyncPlan {
        host_id,
        direction: app_kernel::SftpSyncDirection::LocalToRemote,
        local_root: local_root.clone(),
        remote_root: remote_root.clone(),
        include_delete: true,
        confirmed_delete_paths: Some(preview_delete_paths.clone()),
        dry_run: false,
    }));
    run_tick(&mut state, &mut host, &frame);
    match host.handled_sftp_commands.pop() {
        Some(AppCommand::SftpExecuteSyncPlan {
            include_delete,
            confirmed_delete_paths,
            ..
        }) => {
            assert!(include_delete, "confirmed prod delete must be forwarded");
            assert_eq!(confirmed_delete_paths, Some(preview_delete_paths));
        }
        other => panic!("expected execute sync command, got {other:?}"),
    }

    // Closing sync preview releases modal gating.
    assert!(state.sftp.close_sync_preview());
    run_tick(&mut state, &mut host, &frame);
    assert!(!state.has_blocking_modal());
}

#[test]
fn tail_follow_escapes_path_focuses_same_host_pane_and_respects_lock_and_danger_guard() {
    // Shell escaping: single-quote escaping for spaces, quotes, and shell metacharacters.
    assert_eq!(
        build_tail_follow_command("/var/log/app's data.log"),
        "tail -f '/var/log/app'\\''s data.log'"
    );
    assert_eq!(
        build_tail_follow_command("/var/log/$(whoami);rm.log"),
        "tail -f '/var/log/$(whoami);rm.log'"
    );

    let mut host = FakeSftpSyncHost::dev_and_prod_split();
    let mut state = AppState::from_layout(&host.layout);
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };
    run_tick(&mut state, &mut host, &frame);
    host.pty_outbound.clear();
    host.events.clear();
    // Disable the default prod read-only lock for the normal dispatch check below.
    state.set_pane_read_only_lock(PaneId(2), false);

    // Focused pane 1 is dev (Host 101); tail-follow targets Host 202 -> focuses existing Pane 2.
    state.push_input(TickInput::Command(AppCommand::SftpTailFollow {
        host_id: HostId(202),
        remote_path: "/var/log/app's data.log".to_owned(),
    }));
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.focused_pane_id(), Some(PaneId(2)));
    let sent = host.pty_bytes();
    assert_eq!(
        sent.len(),
        1,
        "expected exactly one tail command dispatch: {sent:?}"
    );
    assert_eq!(
        sent[0].0,
        PaneId(2),
        "tail -f must target the Pane on the same Host"
    );
    assert_eq!(
        String::from_utf8_lossy(&sent[0].1),
        "tail -f '/var/log/app'\\''s data.log'\n"
    );
    assert!(host.events.iter().any(|e| matches!(
        e,
        AppEvent::CommandBatchDispatched {
            source: CommandBatchSource::SftpTailFollow,
            ..
        }
    )));

    // Read-only locked Pane: zero bytes transmitted.
    host.pty_outbound.clear();
    state.set_pane_read_only_lock(PaneId(2), true);
    state.push_input(TickInput::Command(AppCommand::SftpTailFollow {
        host_id: HostId(202),
        remote_path: "/var/log/app.log".to_owned(),
    }));
    run_tick(&mut state, &mut host, &frame);
    assert!(
        host.pty_bytes().is_empty(),
        "read-only locked Pane must receive ZERO tail -f bytes"
    );
    state.set_pane_read_only_lock(PaneId(2), false);

    // Dangerous path text still routes through Danger Guard and blocks before any PTY write.
    host.pty_outbound.clear();
    host.events.clear();
    state.push_input(TickInput::Command(AppCommand::SftpTailFollow {
        host_id: HostId(202),
        remote_path: "/tmp/x'; rm -rf / #".to_owned(),
    }));
    run_tick(&mut state, &mut host, &frame);
    assert!(
        state.danger_dialog.is_open(),
        "tail -f command matching Danger Guard must open confirmation dialog"
    );
    assert!(
        host.pty_bytes().is_empty(),
        "blocked command must send zero bytes"
    );
    assert!(host.events.iter().any(|e| matches!(
        e,
        AppEvent::DangerGuardBlocked {
            source: CommandBatchSource::SftpTailFollow,
            ..
        }
    )));
}

fn assert_within_window(rt: &Runtime<DesktopApp>, key: &str, win_w: f32, win_h: f32) -> [f32; 4] {
    let rect = rt
        .presented(key)
        .unwrap_or_else(|| panic!("expected element `{key}` in presented tree"))
        .0;
    let [x, y, w, h] = rect;
    assert!(
        x >= -0.5 && y >= -0.5 && x + w <= win_w + 0.5 && y + h <= win_h + 0.5,
        "element `{key}` overflowed window bounds: rect={rect:?}, window=({win_w}, {win_h})"
    );
    assert!(
        w > 0.0 && h > 0.0,
        "element `{key}` had non-positive size: rect={rect:?}"
    );
    rect
}

fn click_key(rt: &mut Runtime<DesktopApp>, key: &str, t: &mut f64) {
    let (x, y) = rt
        .find(key)
        .unwrap_or_else(|| panic!("expected clickable element `{key}`"));
    rt.pointer_move(x, y);
    rt.pointer_down(x, y);
    rt.pointer_up(x, y);
    *t += 1.0 / 60.0;
    rt.frame(*t);
}

#[test]
fn headless_sync_preview_prod_delete_guard_diffview_quick_preview_and_context_menu_1140x740() {
    let win_w = 1140.0;
    let win_h = 740.0;
    let mut app = DesktopApp::new_loopback();
    app.step_tick_for_test(0.0);
    let host_id = app.host.summary().host_id;
    let mut rt = Runtime::new(app, view, (win_w, win_h), Env::new(true, 1.0));
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.frame(t);

    // Open SFTP drawer and seed entries for context-menu verification.
    click_key(&mut rt, SFTP_TOGGLE_BUTTON_KEY, &mut t);
    rt.settle_all();
    rt.state.app_state.sftp.set_entries_for_test(vec![
        SftpEntry {
            path: "/srv/app".to_owned(),
            name: "app".to_owned(),
            kind: SftpEntryKind::Directory,
            size: 4096,
            modified_epoch_secs: Some(1_700_000_000),
            permissions: Some(0o755),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
        SftpEntry {
            path: "/srv/app/app.log".to_owned(),
            name: "app.log".to_owned(),
            kind: SftpEntryKind::File,
            size: 2048,
            modified_epoch_secs: Some(1_700_000_120),
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
            detected_type: None,
        },
    ]);
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.settle_all();

    // Right-click directory row -> context menu includes archive + sync actions.
    let [tx, ty, tw, _th] =
        assert_within_window(&rt, feature_sftp_browser::SFTP_FILE_TABLE_KEY, win_w, win_h);
    let rx = tx + tw * 0.4;
    let ry = ty + 42.0;
    rt.pointer_move(rx, ry);
    rt.secondary_down(rx, ry);
    rt.secondary_up(rx, ry);
    t += 1.0 / 60.0;
    rt.frame(t);
    let dir_labels: Vec<String> = rt
        .state
        .app_state
        .shell_ui
        .context_menu
        .as_ref()
        .expect("directory context menu")
        .items
        .iter()
        .filter_map(|it| match it {
            ContextMenuEntry::Action { label, .. } => Some(label.clone()),
            ContextMenuEntry::Divider => None,
        })
        .collect();
    assert!(
        dir_labels.contains(&"下载为 tar.gz 压缩包".to_owned()),
        "got {dir_labels:?}"
    );
    assert!(
        dir_labels.contains(&"增量同步本地目录...".to_owned()),
        "got {dir_labels:?}"
    );
    rt.state.app_state.shell_ui.context_menu = None;
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);

    // Right-click file row -> quick preview + tail -f actions exist.
    let ry_file = ty + 42.0 + 28.0;
    rt.pointer_move(rx, ry_file);
    rt.secondary_down(rx, ry_file);
    rt.secondary_up(rx, ry_file);
    t += 1.0 / 60.0;
    rt.frame(t);
    let file_labels: Vec<String> = rt
        .state
        .app_state
        .shell_ui
        .context_menu
        .as_ref()
        .expect("file context menu")
        .items
        .iter()
        .filter_map(|it| match it {
            ContextMenuEntry::Action { label, .. } => Some(label.clone()),
            ContextMenuEntry::Divider => None,
        })
        .collect();
    assert!(
        file_labels.contains(&"快速预览".to_owned()),
        "got {file_labels:?}"
    );
    assert!(
        file_labels.contains(&"在终端中 tail -f 查看".to_owned()),
        "got {file_labels:?}"
    );
    rt.state.app_state.shell_ui.context_menu = None;
    t += 1.0 / 60.0;
    rt.frame(t);

    // Open prod sync preview, inject plan ready, render within 1140x740.
    let local_root = rt
        .state
        .app_state
        .sftp
        .sync_local_root_for_remote_dir("/srv/app");
    let open_cmd = rt
        .state
        .app_state
        .sftp
        .react_open_sync_preview("/srv/app", "prod-api", true)
        .expect("open sync preview");
    assert!(matches!(open_cmd, AppCommand::SftpComputeSyncPlan { .. }));
    rt.state
        .host
        .inject_sftp_event_for_test(SftpEvent::SyncPlanReady {
            host_id,
            plan: sample_sync_plan(local_root, "/srv/app"),
        });
    rt.state.step_tick_for_test(t);
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);

    for key in [
        SFTP_SYNC_DIALOG_PANEL_KEY,
        SFTP_SYNC_SUMMARY_KEY,
        SFTP_SYNC_DELETE_SWITCH_KEY,
        SFTP_SYNC_EXECUTE_BTN_KEY,
        SFTP_SYNC_DRY_RUN_BTN_KEY,
        SFTP_SYNC_CANCEL_BTN_KEY,
        "vard-sftp-sync-entry-0",
        "vard-sftp-sync-entry-1",
    ] {
        assert_within_window(&rt, key, win_w, win_h);
    }
    assert!(!rt.state.app_state.sftp.sync_ui().unwrap().include_delete);

    // Clicking outside the pre-flight sync dialog must NOT dismiss it (click_outside = false).
    rt.pointer_move(8.0, 8.0);
    rt.pointer_down(8.0, 8.0);
    rt.pointer_up(8.0, 8.0);
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(rt.state.app_state.sftp.is_sync_preview_open());

    // Select Overwrite entry -> diff loads off-UI -> DiffView renders within bounds.
    click_key(&mut rt, &sftp_sync_entry_key(1), &mut t);
    assert_eq!(
        rt.state
            .app_state
            .sftp
            .sync_ui()
            .unwrap()
            .selected_relative_path
            .as_deref(),
        Some("app.conf")
    );
    rt.state
        .host
        .inject_sftp_event_for_test(SftpEvent::SyncDiffReady {
            host_id,
            relative_path: "app.conf".to_owned(),
            local_content: "port=8080\n".to_owned(),
            remote_content: "port=80\n".to_owned(),
        });
    rt.state.step_tick_for_test(t);
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_within_window(&rt, SFTP_SYNC_DIFF_VIEW_KEY, win_w, win_h);

    // Click delete switch on prod -> second-step strong confirmation dialog listing exact paths.
    click_key(&mut rt, SFTP_SYNC_DELETE_SWITCH_KEY, &mut t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(rt.state.app_state.sftp.is_sync_delete_confirm_open());
    assert!(!rt.state.app_state.sftp.sync_ui().unwrap().include_delete);
    assert_within_window(&rt, SFTP_SYNC_DELETE_CONFIRM_PANEL_KEY, win_w, win_h);
    assert_within_window(&rt, &sftp_sync_delete_path_key(0), win_w, win_h);
    assert_within_window(&rt, SFTP_SYNC_DELETE_CONFIRM_CANCEL_BTN_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_SYNC_DELETE_CONFIRM_OK_BTN_KEY, win_w, win_h);

    // Esc cancels strong confirmation without enabling deletion.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(!rt.state.app_state.sftp.is_sync_delete_confirm_open());
    assert!(!rt.state.app_state.sftp.sync_ui().unwrap().include_delete);

    // Second attempt: click explicit confirm button -> deletion enabled.
    click_key(&mut rt, SFTP_SYNC_DELETE_SWITCH_KEY, &mut t);
    rt.settle_all();
    click_key(&mut rt, SFTP_SYNC_DELETE_CONFIRM_OK_BTN_KEY, &mut t);
    rt.settle_all();
    let sync = rt.state.app_state.sftp.sync_ui().unwrap();
    assert!(sync.include_delete);
    assert!(sync.delete_confirmed);
    assert!(!rt.state.app_state.sftp.is_sync_delete_confirm_open());

    // Close sync preview.
    click_key(&mut rt, SFTP_SYNC_CANCEL_BTN_KEY, &mut t);
    assert!(!rt.state.app_state.sftp.is_sync_preview_open());

    // Quick preview modal renders within bounds and closes via button + Esc.
    let preview_cmd = rt
        .state
        .app_state
        .sftp
        .react_quick_preview("/srv/app/app.log")
        .expect("quick preview");
    assert!(matches!(preview_cmd, AppCommand::SftpQuickPreview { .. }));
    rt.state
        .host
        .inject_sftp_event_for_test(SftpEvent::PreviewReady {
            host_id,
            remote_path: "/srv/app/app.log".to_owned(),
            content: "2026-01-01 INFO started\n2026-01-01 WARN retry\n".to_owned(),
            byte_len: 49,
        });
    rt.state.step_tick_for_test(t);
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.settle_all();
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_within_window(&rt, SFTP_PREVIEW_DIALOG_PANEL_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_PREVIEW_BODY_KEY, win_w, win_h);
    assert_within_window(&rt, SFTP_PREVIEW_CLOSE_BTN_KEY, win_w, win_h);
    click_key(&mut rt, SFTP_PREVIEW_CLOSE_BTN_KEY, &mut t);
    assert!(!rt.state.app_state.sftp.is_preview_modal_open());

    rt.state
        .app_state
        .sftp
        .react_quick_preview("/srv/app/app.log");
    rt.state
        .host
        .inject_sftp_event_for_test(SftpEvent::PreviewReady {
            host_id,
            remote_path: "/srv/app/app.log".to_owned(),
            content: "again\n".to_owned(),
            byte_len: 6,
        });
    rt.state.step_tick_for_test(t);
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.settle_all();
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    assert!(!rt.state.app_state.sftp.is_preview_modal_open());
}

// Keep the `SftpTargetContext` import used if future tests extend the seam checks.
#[allow(dead_code)]
fn _target_ctx() -> SftpTargetContext {
    SftpTargetContext {
        pane_id: PaneId(1),
        host_id: HostId(1),
        host_label: "dev".to_owned(),
        cwd: None,
        connected: true,
    }
}

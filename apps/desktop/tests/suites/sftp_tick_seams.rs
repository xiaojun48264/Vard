use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;

use app_kernel::{
    AppCommand, AppEvent, Environment, HostId, HostSummary, PaneId, PaneSummary, PtySendResult,
    SftpEditId, SftpEditStatus, SftpEntry, SftpEntryKind, SftpEvent, SftpHost,
    SftpTransferDirection, SftpTransferId, SftpTransferItem, SftpTransferStatus, SplitAxis, TabId,
    TerminalHost, VaultHost, VaultLockState, VaultStatusProjection, VaultUnlockMode, WorkspaceHost,
    WorkspaceLayout, WorkspaceSummary,
};
use feature_sftp_browser::SftpEditSessionUi;
use vard_desktop::AppState;
use vard_desktop::tick::{FrameCtx, TickHost, TickInput, phase_derive, phase_react, run_tick};
use vt_core::{
    GridPos, MouseButton, PtyOutbound, RenderSnapshot, TerminalKey, TerminalModifiers, VtControl,
    VtEffectEvent,
};

struct MultiPaneSftpFakeHost {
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

impl MultiPaneSftpFakeHost {
    fn two_pane_split() -> Self {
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
}

impl TerminalHost for MultiPaneSftpFakeHost {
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

impl WorkspaceHost for MultiPaneSftpFakeHost {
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

impl VaultHost for MultiPaneSftpFakeHost {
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

impl app_kernel::HostExplorerHost for MultiPaneSftpFakeHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl SftpHost for MultiPaneSftpFakeHost {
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

impl app_kernel::MetricsHost for MultiPaneSftpFakeHost {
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

impl app_kernel::TunnelHost for MultiPaneSftpFakeHost {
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

impl app_kernel::SnippetsHost for MultiPaneSftpFakeHost {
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

impl TickHost for MultiPaneSftpFakeHost {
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

#[test]
fn react_phase_never_derives_sftp_target_focused_projection() {
    let mut host = MultiPaneSftpFakeHost::two_pane_split();
    let mut state = AppState::from_layout(&host.layout);
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.sftp.active_host_id(), Some(HostId(101)));
    host.handled_sftp_commands.clear();

    // Simulate focus changing after Derive but before React (as an in-frame constraint).
    host.set_focused_pane(PaneId(2));
    let _ = phase_react(&mut state, &mut host, &frame);
    assert_eq!(
        state.sftp.active_host_id(),
        Some(HostId(101)),
        "phase_react must not run SFTP derive_focused_pane"
    );
    assert!(host.handled_sftp_commands.is_empty());

    // The next Derive projects the new focused target and React emits queued navigation once.
    assert!(phase_derive(&mut state, &mut host, &frame));
    assert_eq!(state.sftp.active_host_id(), Some(HostId(202)));
    let _ = phase_react(&mut state, &mut host, &frame);
    assert_eq!(
        host.handled_sftp_commands,
        vec![AppCommand::SftpNavigate {
            host_id: HostId(202),
            path: "/srv/prod-api".to_owned(),
        }]
    );
}

#[test]
fn focused_pane_osc7_cwd_changed_auto_follows_in_single_tick_when_enabled_and_stays_put_when_disabled()
 {
    let mut host = MultiPaneSftpFakeHost::two_pane_split();
    let mut state = AppState::from_layout(&host.layout);
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    // Initial tick binds SFTP to focused Pane 1 (HostId(101), /home/dev).
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.sftp.active_host_id(), Some(HostId(101)));
    assert_eq!(state.sftp.current_path(), "/home/dev");
    assert_eq!(
        host.handled_sftp_commands,
        vec![AppCommand::SftpNavigate {
            host_id: HostId(101),
            path: "/home/dev".to_owned(),
        }]
    );
    host.handled_sftp_commands.clear();
    host.events.clear();

    // 1. Focused Pane 1 emits OSC 7 CwdChanged("/var/log/app") -> SAME tick updates SFTP path!
    host.vt_events
        .entry(PaneId(1))
        .or_default()
        .push(VtEffectEvent::CwdChanged("/var/log/app".to_owned()));
    run_tick(&mut state, &mut host, &frame);

    assert_eq!(state.sftp.current_path(), "/var/log/app");
    assert_eq!(
        host.handled_sftp_commands,
        vec![AppCommand::SftpNavigate {
            host_id: HostId(101),
            path: "/var/log/app".to_owned(),
        }]
    );
    assert!(host.events.contains(&AppEvent::PaneCwdChanged {
        pane_id: PaneId(1),
        cwd: "/var/log/app".to_owned(),
    }));
    assert!(host.events.contains(&AppEvent::SftpTargetChanged {
        host_id: HostId(101),
        path: "/var/log/app".to_owned(),
        followed_cwd: true,
    }));
    host.handled_sftp_commands.clear();
    host.events.clear();

    // 2. Unfocused Pane 2 emits OSC 7 CwdChanged -> MUST NOT move SFTP while Pane 1 has focus!
    host.vt_events
        .entry(PaneId(2))
        .or_default()
        .push(VtEffectEvent::CwdChanged(
            "/srv/prod-api/releases".to_owned(),
        ));
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.sftp.active_host_id(), Some(HostId(101)));
    assert_eq!(state.sftp.current_path(), "/var/log/app");
    assert!(host.handled_sftp_commands.is_empty());

    // 3. Turn follow-CWD OFF -> Pane 1 OSC 7 CwdChanged MUST NOT switch SFTP path.
    state.push_input(TickInput::Command(AppCommand::SftpSetFollowCwd(false)));
    run_tick(&mut state, &mut host, &frame);
    assert!(!state.sftp.follow_cwd());
    host.handled_sftp_commands.clear();

    host.vt_events
        .entry(PaneId(1))
        .or_default()
        .push(VtEffectEvent::CwdChanged("/tmp/scratch".to_owned()));
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.sftp.current_path(), "/var/log/app");
    assert!(
        host.handled_sftp_commands.is_empty(),
        "SFTP must not navigate on OSC 7 when follow-CWD is disabled"
    );

    // 4. Turn follow-CWD back ON -> next frame's Derive catches up to Pane 1's latest CWD.
    state.push_input(TickInput::Command(AppCommand::SftpSetFollowCwd(true)));
    run_tick(&mut state, &mut host, &frame);
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.sftp.current_path(), "/tmp/scratch");
    assert_eq!(
        host.handled_sftp_commands,
        vec![AppCommand::SftpNavigate {
            host_id: HostId(101),
            path: "/tmp/scratch".to_owned(),
        }]
    );
}

#[test]
fn switching_focused_pane_updates_sftp_host_and_cwd_and_ingest_streams_transfer_progress() {
    let mut host = MultiPaneSftpFakeHost::two_pane_split();
    let mut state = AppState::from_layout(&host.layout);
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    run_tick(&mut state, &mut host, &frame);
    host.handled_sftp_commands.clear();
    host.events.clear();

    // Switch focus from Pane 1 (Host 101, dev) -> Pane 2 (Host 202, prod).
    // Focus is applied in React; the next frame's Derive projects it into SFTP.
    state.push_input(TickInput::Command(AppCommand::FocusPane(PaneId(2))));
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.focused_pane_id(), Some(PaneId(2)));
    assert_eq!(
        state.sftp.active_pane_id(),
        Some(PaneId(1)),
        "React must not re-run SFTP derive inside the same frame"
    );
    run_tick(&mut state, &mut host, &frame);

    assert_eq!(state.focused_pane_id(), Some(PaneId(2)));
    assert_eq!(state.sftp.active_pane_id(), Some(PaneId(2)));
    assert_eq!(state.sftp.active_host_id(), Some(HostId(202)));
    assert_eq!(state.sftp.active_host_label(), "prod-api");
    assert_eq!(state.sftp.current_path(), "/srv/prod-api");
    assert_eq!(
        host.handled_sftp_commands,
        vec![AppCommand::SftpNavigate {
            host_id: HostId(202),
            path: "/srv/prod-api".to_owned(),
        }]
    );

    // Non-blocking Ingest drains directory listing + transfer progress events in one tick.
    host.sftp_events.push(SftpEvent::DirectoryListed {
        host_id: HostId(202),
        path: "/srv/prod-api".to_owned(),
        entries: vec![SftpEntry {
            name: "service.toml".to_owned(),
            path: "/srv/prod-api/service.toml".to_owned(),
            kind: SftpEntryKind::File,
            size: 2048,
            modified_epoch_secs: Some(1_700_000_123),
            permissions: Some(0o640),
            symlink_target: None,
            symlink_target_is_dir: None,
        }],
    });
    host.sftp_events
        .push(SftpEvent::TransferUpdated(SftpTransferItem {
            id: SftpTransferId(42),
            host_id: HostId(202),
            direction: SftpTransferDirection::Download,
            local_path: PathBuf::from("/tmp/service.toml"),
            remote_path: "/srv/prod-api/service.toml".to_owned(),
            peer_host_id: None,
            peer_remote_path: None,
            bytes_transferred: 1024,
            total_bytes: Some(2048),
            resumed_from_offset: 512,
            status: SftpTransferStatus::Running,
            is_recursive: false,
            files_completed: 0,
            total_files: None,
            current_file: None,
        }));
    host.events.clear();

    run_tick(&mut state, &mut host, &frame);

    assert_eq!(state.sftp.entries().len(), 1);
    assert_eq!(state.sftp.entries()[0].name, "service.toml");
    assert_eq!(state.sftp.transfers().len(), 1);
    assert_eq!(state.sftp.transfers()[0].bytes_transferred, 1024);
    assert!(host.events.contains(&AppEvent::SftpDirectoryLoaded {
        host_id: HostId(202),
        path: "/srv/prod-api".to_owned(),
        entry_count: 1,
    }));
    assert!(host.events.contains(&AppEvent::SftpTransferProgressed {
        transfer_id: SftpTransferId(42),
        bytes_transferred: 1024,
        total_bytes: Some(2048),
        status: SftpTransferStatus::Running,
    }));
}

#[test]
fn sftp_diff_modal_traps_paste_ime_and_pointer_events_without_leaking_to_terminal() {
    let mut host = MultiPaneSftpFakeHost::two_pane_split();
    let mut state = AppState::from_layout(&host.layout);
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    run_tick(&mut state, &mut host, &frame);
    host.pty_outbound.clear();
    host.vt_controls.clear();

    // Open an SFTP DiffView modal.
    state.sftp.open_diff_session_for_test(SftpEditSessionUi {
        edit_id: SftpEditId(7),
        host_id: HostId(101),
        tab_id: Some(TabId(1)),
        pane_id: Some(PaneId(1)),
        remote_path: "/etc/nginx/nginx.conf".to_owned(),
        local_path: PathBuf::from("/tmp/session/nginx.conf"),
        baseline_content: "worker_processes 1;\n".to_owned(),
        baseline_hash: "aaaa".to_owned(),
        baseline_mtime: Some(1_700_000_000),
        baseline_size: 20,
        local_content: "worker_processes 4;\n".to_owned(),
        local_hash: "bbbb".to_owned(),
        status: SftpEditStatus::Modified,
        conflict: None,
        last_error: None,
    });
    assert!(state.sftp.is_diff_modal_open());

    let no_mods = TerminalModifiers::default();
    state.push_input(TickInput::Paste("rm -rf /\n".to_owned()));
    state.push_input(TickInput::ImePreedit {
        text: "nihao".to_owned(),
        cursor_range: Some((0, 5)),
    });
    state.push_input(TickInput::ImeCommit("reboot\n".to_owned()));
    state.push_input(TickInput::PointerDown {
        x_pt: 20.0,
        y_pt: 20.0,
        button: MouseButton::Left,
        mods: no_mods,
    });
    state.push_input(TickInput::PointerDrag {
        x_pt: 40.0,
        y_pt: 20.0,
        button: MouseButton::Left,
        mods: no_mods,
    });
    state.push_input(TickInput::PointerUp {
        x_pt: 40.0,
        y_pt: 20.0,
        button: MouseButton::Left,
        mods: no_mods,
        cancelled: false,
    });
    state.push_input(TickInput::Wheel {
        x_pt: 20.0,
        y_pt: 20.0,
        delta_lines: 3,
        mods: no_mods,
    });
    state.push_input(TickInput::PanePointerDown {
        pane_id: PaneId(2),
        x_pt: 10.0,
        y_pt: 10.0,
        button: MouseButton::Left,
        mods: no_mods,
        clicks: 1,
    });
    state.push_input(TickInput::PaneWheel {
        pane_id: PaneId(2),
        x_pt: 10.0,
        y_pt: 10.0,
        delta_lines: -3,
        mods: no_mods,
    });

    run_tick(&mut state, &mut host, &frame);

    assert!(
        host.pty_outbound.is_empty(),
        "ZERO Paste/IME/pointer bytes may leak to PTY while SFTP DiffView modal is open: {:?}",
        host.pty_outbound
    );
    assert!(
        host.vt_controls.is_empty(),
        "ZERO VT scroll/pointer controls may leak while SFTP DiffView modal is open: {:?}",
        host.vt_controls
    );
    assert!(
        state
            .focused_terminal()
            .expect("focused terminal")
            .ime_preedit()
            .is_none(),
        "IME preedit must not attach to background terminal while SFTP DiffView modal is open"
    );
    assert_eq!(
        state.focused_pane_id(),
        Some(PaneId(1)),
        "clicking background Pane 2 while SFTP DiffView modal is open must not steal focus"
    );
}

#[test]
fn sftp_inline_name_prompt_traps_keys_paste_and_ime_without_leaking_to_terminal() {
    let mut host = MultiPaneSftpFakeHost::two_pane_split();
    let mut state = AppState::from_layout(&host.layout);
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    run_tick(&mut state, &mut host, &frame);
    host.pty_outbound.clear();
    host.handled_sftp_commands.clear();

    assert!(state.sftp.open_create_dir_prompt());
    assert!(state.sftp.is_name_prompt_open());

    let no_mods = TerminalModifiers::default();
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("logs".to_owned()),
        mods: no_mods,
    });
    state.push_input(TickInput::Paste("-2026".to_owned()));
    state.push_input(TickInput::ImePreedit {
        text: "tmp".to_owned(),
        cursor_range: None,
    });
    state.push_input(TickInput::ImeCommit("-prod".to_owned()));
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: no_mods,
    });

    run_tick(&mut state, &mut host, &frame);

    assert!(
        host.pty_outbound.is_empty(),
        "ZERO keys/paste/IME may leak to PTY while SFTP inline name prompt is open: {:?}",
        host.pty_outbound
    );
    assert!(
        state
            .focused_terminal()
            .expect("focused terminal")
            .ime_preedit()
            .is_none()
    );
    assert_eq!(
        host.handled_sftp_commands,
        vec![AppCommand::SftpCreateDir {
            host_id: HostId(101),
            parent_path: "/home/dev".to_owned(),
            name: "logs-2026-prod".to_owned(),
        }]
    );
}

#[test]
fn sftp_request_delete_directory_opens_recursive_confirm_modal_blocks_enter_and_routes_download_dir()
 {
    let mut host = MultiPaneSftpFakeHost::two_pane_split();
    let mut state = AppState::from_layout(&host.layout);
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    run_tick(&mut state, &mut host, &frame);
    host.handled_sftp_commands.clear();
    host.pty_outbound.clear();

    // 1. SftpRequestDelete on a directory opens delete_confirm with recursive warning copy and
    // does NOT execute SftpDelete until explicitly confirmed.
    state.push_input(TickInput::Command(AppCommand::SftpRequestDelete {
        host_id: HostId(101),
        path: "/home/dev/releases".to_owned(),
        is_dir: true,
    }));
    run_tick(&mut state, &mut host, &frame);

    assert!(
        host.handled_sftp_commands.is_empty(),
        "SftpRequestDelete must NEVER execute deletion without explicit confirmation"
    );
    let confirm = state
        .shell_ui
        .delete_confirm
        .as_ref()
        .expect("secondary delete confirmation modal must open");
    assert!(
        confirm.title.contains("递归删除"),
        "directory delete title must state recursive deletion: {}",
        confirm.title
    );
    assert!(
        confirm.desc.contains("所有子目录和文件"),
        "directory delete description must state nested deletion: {}",
        confirm.desc
    );
    assert_eq!(confirm.target_text, "/home/dev/releases");
    assert!(state.has_blocking_modal());

    // 2. Pressing Enter MUST NOT confirm or close the delete confirmation modal!
    let no_mods = TerminalModifiers::default();
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: no_mods,
    });
    run_tick(&mut state, &mut host, &frame);
    assert!(
        state.shell_ui.delete_confirm.is_some(),
        "Enter must NEVER confirm or dismiss recursive directory delete modal"
    );
    assert!(host.handled_sftp_commands.is_empty());
    assert!(host.pty_outbound.is_empty());

    // 3. Pressing Escape cancels safely.
    state.push_input(TickInput::Key {
        key: TerminalKey::Escape,
        mods: no_mods,
    });
    run_tick(&mut state, &mut host, &frame);
    assert!(state.shell_ui.delete_confirm.is_none());
    assert!(host.handled_sftp_commands.is_empty());

    // 4. SftpDownloadDir routes cleanly through tick to SftpHost.
    state.push_input(TickInput::Command(AppCommand::SftpDownloadDir {
        host_id: HostId(101),
        remote_path: "/home/dev/releases".to_owned(),
        local_dir: PathBuf::from("/local/downloads/releases"),
    }));
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(
        host.handled_sftp_commands,
        vec![AppCommand::SftpDownloadDir {
            host_id: HostId(101),
            remote_path: "/home/dev/releases".to_owned(),
            local_dir: PathBuf::from("/local/downloads/releases"),
        }]
    );
}

#[test]
fn sftp_chmod_modal_blocks_prod_pane_input_and_routes_sftp_chmod_command() {
    let mut host = MultiPaneSftpFakeHost::two_pane_split();
    let mut state = AppState::from_layout(&host.layout);
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    // Focus Pane 2 (prod-api, HostId(202)) and let the next Derive project SFTP target.
    state.push_input(TickInput::Command(AppCommand::FocusPane(PaneId(2))));
    run_tick(&mut state, &mut host, &frame);
    run_tick(&mut state, &mut host, &frame);
    host.handled_sftp_commands.clear();
    host.pty_outbound.clear();
    host.vt_controls.clear();

    state.sftp.set_entries_for_test(vec![SftpEntry {
        name: "service.toml".to_owned(),
        path: "/srv/prod-api/service.toml".to_owned(),
        kind: SftpEntryKind::File,
        size: 1024,
        modified_epoch_secs: None,
        permissions: Some(0o644),
        symlink_target: None,
        symlink_target_is_dir: None,
    }]);

    assert!(
        state
            .sftp
            .open_chmod_modal_for("/srv/prod-api/service.toml")
    );
    assert!(state.sftp.is_chmod_modal_open());
    assert!(
        state.has_blocking_modal(),
        "chmod modal MUST be registered in AppState::has_blocking_modal()"
    );

    let no_mods = TerminalModifiers::default();
    state.push_input(TickInput::Paste("rm -rf /\n".to_owned()));
    state.push_input(TickInput::ImePreedit {
        text: "nihao".to_owned(),
        cursor_range: Some((0, 5)),
    });
    state.push_input(TickInput::ImeCommit("reboot\n".to_owned()));
    state.push_input(TickInput::PointerDown {
        x_pt: 20.0,
        y_pt: 20.0,
        button: MouseButton::Left,
        mods: no_mods,
    });
    state.push_input(TickInput::PanePointerDown {
        pane_id: PaneId(1),
        x_pt: 10.0,
        y_pt: 10.0,
        button: MouseButton::Left,
        mods: no_mods,
        clicks: 1,
    });
    state.push_input(TickInput::Wheel {
        x_pt: 20.0,
        y_pt: 20.0,
        delta_lines: 3,
        mods: no_mods,
    });
    run_tick(&mut state, &mut host, &frame);

    assert!(
        host.pty_outbound.is_empty(),
        "ZERO Paste/IME/pointer bytes may leak to prod PTY while chmod modal is open: {:?}",
        host.pty_outbound
    );
    assert!(host.vt_controls.is_empty());
    assert_eq!(
        state.focused_pane_id(),
        Some(PaneId(2)),
        "clicking background Pane 1 while chmod modal is open must not steal focus"
    );

    // Set valid octal and press Enter -> routes AppCommand::SftpChmod cleanly.
    assert!(state.sftp.set_chmod_octal_input("0600"));
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: no_mods,
    });
    run_tick(&mut state, &mut host, &frame);

    assert!(!state.sftp.is_chmod_modal_open());
    assert!(!state.has_blocking_modal());
    assert_eq!(
        host.handled_sftp_commands,
        vec![AppCommand::SftpChmod {
            host_id: HostId(202),
            path: "/srv/prod-api/service.toml".to_owned(),
            mode: 0o0600,
            recursive: false,
        }]
    );
    assert!(host.pty_outbound.is_empty());
}

#[test]
fn sftp_inline_path_edit_and_filter_trap_input_and_blur_cleanly_on_terminal_click() {
    let mut host = MultiPaneSftpFakeHost::two_pane_split();
    let mut state = AppState::from_layout(&host.layout);
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    run_tick(&mut state, &mut host, &frame);
    host.handled_sftp_commands.clear();
    host.pty_outbound.clear();

    // 1. Editable address bar captures typing/paste/IME and submits SftpNavigate on Enter.
    assert!(state.sftp.begin_path_edit());
    state.sftp.set_path_edit_text("/etc");
    let no_mods = TerminalModifiers::default();
    state.push_input(TickInput::Paste("/nginx".to_owned()));
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: no_mods,
    });
    run_tick(&mut state, &mut host, &frame);

    assert!(host.pty_outbound.is_empty());
    assert_eq!(
        host.handled_sftp_commands,
        vec![AppCommand::SftpNavigate {
            host_id: HostId(101),
            path: "/etc/nginx".to_owned(),
        }]
    );
    host.handled_sftp_commands.clear();

    // 2. Focused filter captures typing without leaking to PTY; clicking terminal returns focus.
    state.sftp.set_entries_for_test(vec![
        SftpEntry {
            name: "nginx.conf".to_owned(),
            path: "/etc/nginx/nginx.conf".to_owned(),
            kind: SftpEntryKind::File,
            size: 128,
            modified_epoch_secs: None,
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
        },
        SftpEntry {
            name: "mime.types".to_owned(),
            path: "/etc/nginx/mime.types".to_owned(),
            kind: SftpEntryKind::File,
            size: 256,
            modified_epoch_secs: None,
            permissions: Some(0o644),
            symlink_target: None,
            symlink_target_is_dir: None,
        },
    ]);
    state.sftp.set_filter_focused(true);
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("nginx".to_owned()),
        mods: no_mods,
    });
    run_tick(&mut state, &mut host, &frame);

    assert!(host.pty_outbound.is_empty());
    assert!(host.handled_sftp_commands.is_empty());
    assert_eq!(state.sftp.visible_entries().len(), 1);
    assert_eq!(state.sftp.visible_entries()[0].name, "nginx.conf");

    // Click terminal viewport -> blurs SFTP filter so subsequent typing reaches PTY losslessly!
    state.push_input(TickInput::PanePointerDown {
        pane_id: PaneId(1),
        x_pt: 24.0,
        y_pt: 24.0,
        button: MouseButton::Left,
        mods: no_mods,
        clicks: 1,
    });
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("ls".to_owned()),
        mods: no_mods,
    });
    run_tick(&mut state, &mut host, &frame);

    assert!(!state.sftp.is_filter_focused());
    assert_eq!(state.sftp.filter_query(), "nginx");
    assert!(
        !host.pty_outbound.is_empty(),
        "typing after clicking terminal viewport must reach PTY losslessly"
    );
}

use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, AppEvent, ClosePaneOutcome, CloseTabOutcome, CreateTabOutcome, DetachedWindowId,
    Environment, HostExplorerHost, HostId, HostSummary, PaneId, PaneSummary, PersistTarget,
    PtySendResult, ReattachTabOutcome, SplitAxis, SplitId, SplitPaneOutcome, TabId,
    TearOffTabOutcome, TerminalHost, VaultHost, VaultLockState, VaultStatusProjection,
    VaultUnlockMode, WorkspaceHost, WorkspaceLayout, WorkspaceSummary, WorkspaceVisibilityDiff,
};
use bytes::Bytes;
use tempfile::TempDir;
use vard_desktop::tick::{FrameCtx, TickHost, TickInput, run_tick};
use vard_desktop::{AppState, DesktopHost};
use vt_core::{
    GridPos, PtyOutbound, RenderSnapshot, TerminalKey, TerminalModifiers, VtControl, VtEffectEvent,
};

struct FakeWorkspaceHost {
    layout: WorkspaceLayout,
    summaries: BTreeMap<PaneId, PaneSummary>,
    dirty_snapshots: BTreeMap<PaneId, RenderSnapshot>,
    snapshot_take_calls: BTreeMap<PaneId, usize>,
    sent_vt_controls: Vec<(PaneId, VtControl)>,
    sent_pty_outbounds: Vec<(PaneId, PtyOutbound)>,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
    layout_dirty: bool,
    layout_persist_count: usize,
}

impl FakeWorkspaceHost {
    fn new(initial_pane: PaneId) -> Self {
        let mut summaries = BTreeMap::new();
        summaries.insert(
            initial_pane,
            PaneSummary {
                pane_id: initial_pane,
                tab_id: TabId(1),
                host_id: HostId(1),
                host_label: "dev-box".to_owned(),
                environment: Environment::Dev,
                title: "shell-1".to_owned(),
                cwd: None,
                connected: true,
            },
        );
        Self {
            layout: WorkspaceLayout::single_pane(TabId(1), initial_pane, "Tab 1"),
            summaries,
            dirty_snapshots: BTreeMap::new(),
            snapshot_take_calls: BTreeMap::new(),
            sent_vt_controls: Vec::new(),
            sent_pty_outbounds: Vec::new(),
            commands: VecDeque::new(),
            events: Vec::new(),
            layout_dirty: false,
            layout_persist_count: 0,
        }
    }

    fn insert_pane_summary(&mut self, tab_id: TabId, pane_id: PaneId) {
        self.summaries.insert(
            pane_id,
            PaneSummary {
                pane_id,
                tab_id,
                host_id: HostId(pane_id.0),
                host_label: format!("host-{}", pane_id.0),
                environment: Environment::Dev,
                title: format!("shell-{}", pane_id.0),
                cwd: None,
                connected: true,
            },
        );
    }
}

impl TerminalHost for FakeWorkspaceHost {
    fn take_dirty_snapshot(&mut self, pane_id: PaneId) -> Option<RenderSnapshot> {
        *self.snapshot_take_calls.entry(pane_id).or_insert(0) += 1;
        self.dirty_snapshots.remove(&pane_id)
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

impl WorkspaceHost for FakeWorkspaceHost {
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
        self.summaries.get(&pane_id).cloned()
    }

    fn set_focused_pane(&mut self, pane_id: PaneId) {
        if self.layout.focus_pane(pane_id).is_none() {
            self.layout.focused_pane_id = Some(pane_id);
        }
    }

    fn update_pane_title(&mut self, pane_id: PaneId, title: String) {
        if let Some(s) = self.summaries.get_mut(&pane_id) {
            s.title = title;
        }
    }

    fn update_pane_cwd(&mut self, pane_id: PaneId, cwd: String) {
        if let Some(s) = self.summaries.get_mut(&pane_id) {
            s.cwd = Some(cwd);
        }
    }

    fn mark_layout_dirty(&mut self) {
        self.layout_dirty = true;
    }

    fn workspace_layout(&self) -> WorkspaceLayout {
        self.layout.clone()
    }

    fn create_tab(&mut self, title: Option<String>) -> Option<CreateTabOutcome> {
        let out = self.layout.create_tab(title);
        self.insert_pane_summary(out.tab_id, out.pane_id);
        Some(out)
    }

    fn switch_tab(&mut self, tab_id: TabId) -> Option<WorkspaceVisibilityDiff> {
        self.layout.switch_tab(tab_id)
    }

    fn close_tab(&mut self, tab_id: TabId) -> Option<CloseTabOutcome> {
        let out = self.layout.close_tab(tab_id)?;
        for pid in &out.closed_pane_ids {
            self.summaries.remove(pid);
        }
        Some(out)
    }

    fn reorder_tab(&mut self, from_index: usize, to_index: usize) -> bool {
        self.layout.reorder_tab(from_index, to_index)
    }

    fn tear_off_tab(
        &mut self,
        tab_id: TabId,
        drop_position: Option<[f32; 2]>,
    ) -> Option<TearOffTabOutcome> {
        self.layout.tear_off_tab(tab_id, drop_position)
    }

    fn reattach_tab(
        &mut self,
        window_id: DetachedWindowId,
        tab_id: TabId,
    ) -> Option<ReattachTabOutcome> {
        self.layout.reattach_tab(window_id, tab_id)
    }

    fn split_pane(&mut self, pane_id: PaneId, axis: SplitAxis) -> Option<SplitPaneOutcome> {
        let out = self.layout.split_pane(pane_id, axis)?;
        self.insert_pane_summary(out.tab_id, out.new_pane_id);
        Some(out)
    }

    fn close_pane(&mut self, pane_id: PaneId) -> Option<ClosePaneOutcome> {
        let out = self.layout.close_pane(pane_id)?;
        self.summaries.remove(&pane_id);
        Some(out)
    }

    fn set_split_ratio(&mut self, split_id: SplitId, ratio: f32) -> Option<Vec<PaneId>> {
        self.layout.set_split_ratio(split_id, ratio)
    }

    fn focus_next_pane(&mut self, reverse: bool) -> Option<PaneId> {
        self.layout.focus_next_pane_in_active_tab(reverse)
    }
}

impl VaultHost for FakeWorkspaceHost {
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

impl HostExplorerHost for FakeWorkspaceHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::SftpHost for FakeWorkspaceHost {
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

impl app_kernel::MetricsHost for FakeWorkspaceHost {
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

impl app_kernel::TunnelHost for FakeWorkspaceHost {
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

impl app_kernel::SnippetsHost for FakeWorkspaceHost {
    fn snippet_pane_summaries(&self) -> Vec<PaneSummary> {
        self.summaries.values().cloned().collect()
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

impl TickHost for FakeWorkspaceHost {
    fn send_vt_control(&mut self, pane_id: PaneId, ctrl: VtControl) -> bool {
        self.sent_vt_controls.push((pane_id, ctrl));
        true
    }

    fn try_send_pty(&mut self, pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult {
        self.sent_pty_outbounds.push((pane_id, outbound));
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
        std::mem::take(&mut self.layout_dirty)
    }

    fn schedule_async_persist(&mut self) {
        self.layout_persist_count += 1;
    }

    fn schedule_async_persist_target(&mut self, target: PersistTarget) {
        if target == PersistTarget::Layout {
            self.layout_persist_count += 1;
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
fn tab_switch_and_tear_off_suppress_hidden_panes_and_restore_visible_panes() {
    let mut state = AppState::new(PaneId(1));
    let mut host = FakeWorkspaceHost::new(PaneId(1));

    // Split Tab 1 horizontally -> Pane 1 | Pane 2.
    state.push_input(TickInput::Command(AppCommand::SplitPane {
        pane_id: PaneId(1),
        axis: SplitAxis::Horizontal,
    }));
    run_tick(&mut state, &mut host, &frame(0.0));
    let pane2 = host.layout.focused_pane_id.expect("pane 2 focused");
    assert_ne!(pane2, PaneId(1));
    assert!(state.terminal(PaneId(1)).unwrap().visible());
    assert!(state.terminal(pane2).unwrap().visible());

    // Create Tab 2 (Pane 3) -> Tab 1 panes MUST receive VtControl::SetVisible(false)!
    host.sent_vt_controls.clear();
    state.push_input(TickInput::Command(AppCommand::CreateTab {
        title: Some("Tab 2".to_owned()),
    }));
    run_tick(&mut state, &mut host, &frame(0.1));
    let tab2 = host.layout.active_tab_id;
    let pane3 = host.layout.focused_pane_id.expect("pane 3 focused");

    assert!(
        host.sent_vt_controls
            .iter()
            .any(|(p, c)| *p == PaneId(1) && matches!(c, VtControl::SetVisible(false))),
        "Pane 1 must receive SetVisible(false) when hidden: {:?}",
        host.sent_vt_controls
    );
    assert!(
        host.sent_vt_controls
            .iter()
            .any(|(p, c)| *p == pane2 && matches!(c, VtControl::SetVisible(false))),
        "Pane 2 must receive SetVisible(false) when hidden: {:?}",
        host.sent_vt_controls
    );
    assert!(!state.terminal(PaneId(1)).unwrap().visible());
    assert!(!state.terminal(pane2).unwrap().visible());
    assert!(state.terminal(pane3).unwrap().visible());

    // Background Tab 1 panes MUST NOT poll take_dirty_snapshot during Ingest!
    host.snapshot_take_calls.clear();
    host.dirty_snapshots
        .insert(PaneId(1), RenderSnapshot::default());
    host.dirty_snapshots
        .insert(pane2, RenderSnapshot::default());
    host.dirty_snapshots
        .insert(pane3, RenderSnapshot::default());
    run_tick(&mut state, &mut host, &frame(0.2));
    assert_eq!(
        host.snapshot_take_calls
            .get(&PaneId(1))
            .copied()
            .unwrap_or(0),
        0
    );
    assert_eq!(
        host.snapshot_take_calls.get(&pane2).copied().unwrap_or(0),
        0
    );
    assert_eq!(
        host.snapshot_take_calls.get(&pane3).copied().unwrap_or(0),
        1
    );

    // Switch back to Tab 1 -> Pane 3 gets SetVisible(false), Pane 1 & Pane 2 get SetVisible(true).
    host.sent_vt_controls.clear();
    state.push_input(TickInput::Command(AppCommand::SwitchTab(TabId(1))));
    run_tick(&mut state, &mut host, &frame(0.3));
    assert!(
        host.sent_vt_controls
            .iter()
            .any(|(p, c)| *p == pane3 && matches!(c, VtControl::SetVisible(false)))
    );
    assert!(
        host.sent_vt_controls
            .iter()
            .any(|(p, c)| *p == PaneId(1) && matches!(c, VtControl::SetVisible(true)))
    );
    assert!(
        host.sent_vt_controls
            .iter()
            .any(|(p, c)| *p == pane2 && matches!(c, VtControl::SetVisible(true)))
    );
    assert_eq!(state.focused_pane_id(), Some(pane2));

    // Tear off active Tab 1 -> Pane 1 & Pane 2 get SetVisible(false), Tab 2 Pane 3 gets SetVisible(true).
    host.sent_vt_controls.clear();
    state.push_input(TickInput::Command(AppCommand::TearOffTab {
        tab_id: TabId(1),
        drop_position_tenths: Some([2000, 1500]),
    }));
    run_tick(&mut state, &mut host, &frame(0.4));
    assert_eq!(host.layout.active_tab_id, tab2);
    assert!(
        host.sent_vt_controls
            .iter()
            .any(|(p, c)| *p == PaneId(1) && matches!(c, VtControl::SetVisible(false)))
    );
    assert!(
        host.sent_vt_controls
            .iter()
            .any(|(p, c)| *p == pane2 && matches!(c, VtControl::SetVisible(false)))
    );
    assert!(
        host.sent_vt_controls
            .iter()
            .any(|(p, c)| *p == pane3 && matches!(c, VtControl::SetVisible(true)))
    );
    let win_id = host.layout.detached_windows[0].id;

    // Reattach Tab 1 -> Pane 3 gets SetVisible(false), Pane 1 & Pane 2 get SetVisible(true).
    host.sent_vt_controls.clear();
    state.push_input(TickInput::Command(AppCommand::ReattachTab {
        window_id: win_id,
        tab_id: TabId(1),
    }));
    run_tick(&mut state, &mut host, &frame(0.5));
    assert_eq!(host.layout.active_tab_id, TabId(1));
    assert!(
        host.sent_vt_controls
            .iter()
            .any(|(p, c)| *p == pane3 && matches!(c, VtControl::SetVisible(false)))
    );
    assert!(
        host.sent_vt_controls
            .iter()
            .any(|(p, c)| *p == PaneId(1) && matches!(c, VtControl::SetVisible(true)))
    );
    assert!(
        host.sent_vt_controls
            .iter()
            .any(|(p, c)| *p == pane2 && matches!(c, VtControl::SetVisible(true)))
    );
}

#[test]
fn nested_split_resize_targets_only_changed_panes_and_keys_route_strictly_to_focused_pane() {
    let mut state = AppState::new(PaneId(1));
    let mut host = FakeWorkspaceHost::new(PaneId(1));

    // Build A | (B / C) => Pane 1 | (Pane 2 / Pane 3).
    state.push_input(TickInput::Command(AppCommand::SplitPane {
        pane_id: PaneId(1),
        axis: SplitAxis::Horizontal,
    }));
    run_tick(&mut state, &mut host, &frame(0.0));
    let pane_b = host.layout.focused_pane_id.unwrap();

    state.push_input(TickInput::Command(AppCommand::SplitPane {
        pane_id: pane_b,
        axis: SplitAxis::Vertical,
    }));
    run_tick(&mut state, &mut host, &frame(0.05));
    let pane_c = host.layout.focused_pane_id.unwrap();

    // Establish initial viewport sizes for A, B, C.
    let (cw, ch) = state.terminal(PaneId(1)).unwrap().cell_size();
    let w_a = 24.0 + 40.0 * cw + 1.0;
    let h_a = 20.0 + 30.0 * ch + 1.0;
    let w_bc = 24.0 + 50.0 * cw + 1.0;
    let h_b = 20.0 + 15.0 * ch + 1.0;
    let h_c = 20.0 + 15.0 * ch + 1.0;

    state.push_input(TickInput::PaneViewportResized {
        pane_id: PaneId(1),
        width_pt: w_a,
        height_pt: h_a,
    });
    state.push_input(TickInput::PaneViewportResized {
        pane_id: pane_b,
        width_pt: w_bc,
        height_pt: h_b,
    });
    state.push_input(TickInput::PaneViewportResized {
        pane_id: pane_c,
        width_pt: w_bc,
        height_pt: h_c,
    });
    run_tick(&mut state, &mut host, &frame(0.10));
    host.sent_vt_controls.clear();
    host.sent_pty_outbounds.clear();

    // Move inner horizontal divider between B and C: A keeps same (cols, rows) (even with +1px jitter),
    // B grows to 20 rows, C shrinks to 10 rows -> ONLY B and C must receive Resize!
    state.push_input(TickInput::PaneViewportResized {
        pane_id: PaneId(1),
        width_pt: w_a + 1.0,
        height_pt: h_a + 1.0,
    });
    state.push_input(TickInput::PaneViewportResized {
        pane_id: pane_b,
        width_pt: w_bc,
        height_pt: 20.0 + 20.0 * ch + 1.0,
    });
    state.push_input(TickInput::PaneViewportResized {
        pane_id: pane_c,
        width_pt: w_bc,
        height_pt: 20.0 + 10.0 * ch + 1.0,
    });
    run_tick(&mut state, &mut host, &frame(0.15));

    let resized_vt_panes: Vec<PaneId> = host
        .sent_vt_controls
        .iter()
        .filter_map(|(pid, c)| matches!(c, VtControl::Resize { .. }).then_some(*pid))
        .collect();
    let resized_pty_panes: Vec<PaneId> = host
        .sent_pty_outbounds
        .iter()
        .filter_map(|(pid, o)| matches!(o, PtyOutbound::Resize { .. }).then_some(*pid))
        .collect();
    assert_eq!(resized_vt_panes, vec![pane_b, pane_c]);
    assert_eq!(resized_pty_panes, vec![pane_b, pane_c]);

    // Keyboard + lossless Ctrl+C/Ctrl+R + Paste route STRICTLY to currently focused Pane (pane_c).
    host.sent_pty_outbounds.clear();
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("c".into()),
        mods: TerminalModifiers::CTRL,
    });
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("r".into()),
        mods: TerminalModifiers::CTRL,
    });
    state.push_input(TickInput::Paste("echo hi".to_owned()));
    run_tick(&mut state, &mut host, &frame(0.20));
    assert_eq!(
        host.sent_pty_outbounds,
        vec![
            (pane_c, PtyOutbound::Bytes(Bytes::from_static(b"\x03"))),
            (pane_c, PtyOutbound::Bytes(Bytes::from_static(b"\x12"))),
            (pane_c, PtyOutbound::Bytes(Bytes::from_static(b"echo hi"))),
        ]
    );

    // Focus Pane B via FocusPane and verify input routes strictly to Pane B.
    host.sent_pty_outbounds.clear();
    state.push_input(TickInput::Command(AppCommand::FocusPane(pane_b)));
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("b".into()),
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(0.25));
    assert_eq!(
        host.sent_pty_outbounds,
        vec![(pane_b, PtyOutbound::Bytes(Bytes::from_static(b"b")))]
    );

    // Close focused Pane B -> focus falls back to Pane C, and typing routes strictly to Pane C.
    host.sent_pty_outbounds.clear();
    state.push_input(TickInput::Command(AppCommand::ClosePane(pane_b)));
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("z".into()),
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(0.30));
    assert_eq!(state.focused_pane_id(), Some(pane_c));
    assert!(state.terminal(pane_b).is_none());
    assert_eq!(
        host.sent_pty_outbounds,
        vec![(pane_c, PtyOutbound::Bytes(Bytes::from_static(b"z")))]
    );
}

#[test]
fn layout_dirty_debounces_500ms_persists_atomically_off_ui_thread_and_restores_on_startup() {
    let dir = TempDir::new().expect("tempdir");
    let layout_path = dir.path().join("workspace-layout.json");

    let mut host = DesktopHost::new_with_layout_path(
        PaneId(1),
        "local-dev",
        Environment::Dev,
        layout_path.clone(),
    );
    let mut state = AppState::from_layout(&host.workspace_layout());

    // Build nested split in Tab 1 (Pane 1 | (Pane 2 / Pane 3)) + Tab 2 (Pane 4), then switch back to Tab 1.
    state.push_input(TickInput::Command(AppCommand::SplitPane {
        pane_id: PaneId(1),
        axis: SplitAxis::Horizontal,
    }));
    run_tick(&mut state, &mut host, &frame(0.10));
    let pane2 = host.focused_pane().unwrap();

    state.push_input(TickInput::Command(AppCommand::SplitPane {
        pane_id: pane2,
        axis: SplitAxis::Vertical,
    }));
    run_tick(&mut state, &mut host, &frame(0.20));

    state.push_input(TickInput::Command(AppCommand::SetSplitRatio {
        split_id: SplitId(1),
        ratio_bps: 3500,
    }));
    state.push_input(TickInput::Command(AppCommand::CreateTab {
        title: Some("Ops Tab".to_owned()),
    }));
    run_tick(&mut state, &mut host, &frame(0.35));
    let pane4 = host.focused_pane().unwrap();

    state.push_input(TickInput::Command(AppCommand::SwitchTab(TabId(1))));
    run_tick(&mut state, &mut host, &frame(0.40));

    // At t=0.70 (only 300ms since last dirty at t=0.40): file MUST NOT be written yet!
    run_tick(&mut state, &mut host, &frame(0.70));
    assert!(
        !layout_path.exists(),
        "layout must not persist before 500ms debounce window elapses"
    );

    // At t=0.95 (>= 500ms since t=0.40): triggers off-UI-thread atomic write via PersistWorker!
    run_tick(&mut state, &mut host, &frame(0.95));

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut persisted = false;
    let mut t = 1.00;
    while Instant::now() < deadline && !persisted {
        run_tick(&mut state, &mut host, &frame(t));
        for ev in host.drain_events_for_test() {
            if ev == AppEvent::LayoutPersisted {
                persisted = true;
            }
        }
        t += 0.05;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(persisted, "expected async AppEvent::LayoutPersisted");
    assert!(layout_path.exists(), "layout JSON must exist on disk");

    // Verify no leftover temp files remain next to the atomically renamed layout file.
    let leftover_tmps: Vec<_> = std::fs::read_dir(dir.path())
        .unwrap()
        .filter_map(Result::ok)
        .filter(|e| e.file_name().to_string_lossy().contains(".tmp."))
        .collect();
    assert!(
        leftover_tmps.is_empty(),
        "atomic write+rename must leave zero temp files: {leftover_tmps:?}"
    );

    let expected_layout = host.workspace_layout();
    drop(host);

    // Boot a brand new DesktopHost + AppState restoring from `layout_path`!
    let restored_host =
        DesktopHost::new_restoring_layout(layout_path, "local-dev", Environment::Dev, None);
    let restored_state = AppState::from_layout(&restored_host.workspace_layout());
    assert_eq!(restored_host.workspace_layout(), expected_layout);
    assert_eq!(restored_state.active_tab_id(), TabId(1));
    assert!(restored_state.terminal(PaneId(1)).unwrap().visible());
    assert!(restored_state.terminal(pane2).unwrap().visible());
    assert!(
        !restored_state.terminal(pane4).unwrap().visible(),
        "restored background Tab 2 pane must start hidden"
    );
}

#[test]
fn focus_pane_within_same_tab_marks_layout_dirty() {
    let mut host = FakeWorkspaceHost::new(PaneId(1));
    let mut state = AppState::from_layout(&host.workspace_layout());

    state.push_input(TickInput::Command(AppCommand::SplitPane {
        pane_id: PaneId(1),
        axis: SplitAxis::Horizontal,
    }));
    run_tick(&mut state, &mut host, &frame(0.1));
    let pane2 = state.focused_pane_id().expect("pane 2 focused");
    assert_ne!(pane2, PaneId(1));

    // Clear layout_dirty by letting Persist flush.
    run_tick(&mut state, &mut host, &frame(0.7));
    let persists_before = host.layout_persist_count;

    // Switching focus back to Pane 1 within the SAME Tab must mark layout_dirty and persist!
    state.push_input(TickInput::Command(AppCommand::FocusPane(PaneId(1))));
    run_tick(&mut state, &mut host, &frame(0.8));
    run_tick(&mut state, &mut host, &frame(1.4));
    assert_eq!(
        host.layout_persist_count,
        persists_before + 1,
        "FocusPane within the same Tab must mark layout_dirty for debounced persistence"
    );
}

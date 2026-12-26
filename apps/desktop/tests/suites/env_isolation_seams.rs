use std::collections::{BTreeMap, VecDeque};

use app_kernel::{
    AppCommand, AppEvent, ClosePaneOutcome, CloseTabOutcome, CreateTabOutcome, DetachedWindowId,
    Environment, HostExplorerHost, HostId, HostSummary, MetricsHost, MetricsSample, MetricsTarget,
    OpenHostTarget, PaneId, PaneSummary, PtySendResult, ReattachTabOutcome, SftpEvent, SftpHost,
    SplitAxis, SplitId, SplitPaneOutcome, TabId, TearOffTabOutcome, TerminalHost, TunnelEvent,
    TunnelHost, VaultHost, VaultLockState, VaultStatusProjection, VaultUnlockMode, WorkspaceHost,
    WorkspaceLayout, WorkspaceSummary, WorkspaceVisibilityDiff,
};
use vard_desktop::AppState;
use vard_desktop::tick::{
    FrameCtx, OpenHostPaneOutcome, TickHost, TickInput, phase_derive, run_tick,
};
use vt_core::{
    GridPos, MouseButton, PtyOutbound, RenderSnapshot, TerminalModifiers, VtControl, VtEffectEvent,
};

struct FakeMixedEnvHost {
    layout: WorkspaceLayout,
    summaries: BTreeMap<PaneId, PaneSummary>,
    catalog: BTreeMap<HostId, (String, Environment)>,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
    layout_dirty: bool,
}

impl FakeMixedEnvHost {
    fn new_split_dev_and_prod() -> (Self, PaneId, PaneId) {
        let dev_pane = PaneId(1);
        let mut layout = WorkspaceLayout::single_pane(TabId(1), dev_pane, "Mixed Tab");
        let split = layout
            .split_pane(dev_pane, SplitAxis::Horizontal)
            .expect("split tab");
        let prod_pane = split.new_pane_id;
        // Start with dev pane focused on the left and prod pane on the right in the SAME Tab.
        layout.focus_pane(dev_pane);

        let mut summaries = BTreeMap::new();
        summaries.insert(
            dev_pane,
            PaneSummary {
                pane_id: dev_pane,
                tab_id: TabId(1),
                host_id: HostId(10),
                host_label: "dev-app-01".to_owned(),
                environment: Environment::Dev,
                title: "bash".to_owned(),
                cwd: Some("/srv/dev".to_owned()),
                connected: true,
            },
        );
        summaries.insert(
            prod_pane,
            PaneSummary {
                pane_id: prod_pane,
                tab_id: TabId(1),
                host_id: HostId(20),
                host_label: "prod-db-01".to_owned(),
                environment: Environment::Prod,
                title: "psql".to_owned(),
                cwd: Some("/var/lib/postgresql".to_owned()),
                connected: true,
            },
        );

        let host = Self {
            layout,
            summaries,
            catalog: BTreeMap::new(),
            commands: VecDeque::new(),
            events: Vec::new(),
            layout_dirty: false,
        };
        (host, dev_pane, prod_pane)
    }

    fn new_single_dev_with_catalog() -> (Self, PaneId) {
        let dev_pane = PaneId(1);
        let layout = WorkspaceLayout::single_pane(TabId(1), dev_pane, "Dev Tab");
        let mut summaries = BTreeMap::new();
        summaries.insert(
            dev_pane,
            PaneSummary {
                pane_id: dev_pane,
                tab_id: TabId(1),
                host_id: HostId(10),
                host_label: "dev-app-01".to_owned(),
                environment: Environment::Dev,
                title: "bash".to_owned(),
                cwd: None,
                connected: true,
            },
        );
        let mut catalog = BTreeMap::new();
        catalog.insert(HostId(20), ("prod-api-01".to_owned(), Environment::Prod));
        catalog.insert(
            HostId(30),
            ("staging-web-01".to_owned(), Environment::Staging),
        );

        let host = Self {
            layout,
            summaries,
            catalog,
            commands: VecDeque::new(),
            events: Vec::new(),
            layout_dirty: false,
        };
        (host, dev_pane)
    }
}

impl TerminalHost for FakeMixedEnvHost {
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

impl WorkspaceHost for FakeMixedEnvHost {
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
        self.summaries.insert(
            out.pane_id,
            PaneSummary {
                pane_id: out.pane_id,
                tab_id: out.tab_id,
                host_id: HostId(out.pane_id.0),
                host_label: "dev-default".to_owned(),
                environment: Environment::Dev,
                title: "bash".to_owned(),
                cwd: None,
                connected: true,
            },
        );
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
        self.summaries.insert(
            out.new_pane_id,
            PaneSummary {
                pane_id: out.new_pane_id,
                tab_id: out.tab_id,
                host_id: HostId(out.new_pane_id.0),
                host_label: "dev-split".to_owned(),
                environment: Environment::Dev,
                title: "bash".to_owned(),
                cwd: None,
                connected: true,
            },
        );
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

impl VaultHost for FakeMixedEnvHost {
    fn vault_status(&self) -> VaultStatusProjection {
        VaultStatusProjection {
            lock_state: VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            },
            host_count: self.catalog.len(),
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

impl HostExplorerHost for FakeMixedEnvHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl SftpHost for FakeMixedEnvHost {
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

impl MetricsHost for FakeMixedEnvHost {
    fn drain_metrics_samples(&mut self) -> Vec<MetricsSample> {
        Vec::new()
    }

    fn focused_metrics_target(&self) -> Option<MetricsTarget> {
        None
    }

    fn queue_metrics_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_metrics_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl TunnelHost for FakeMixedEnvHost {
    fn drain_tunnel_events(&mut self) -> Vec<TunnelEvent> {
        Vec::new()
    }

    fn focused_tunnel_host(&self) -> Option<(HostId, String)> {
        let pane_id = self.layout.focused_pane_id?;
        let summary = self.summaries.get(&pane_id)?;
        Some((summary.host_id, summary.host_label.clone()))
    }

    fn push_tunnel_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_tunnel_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl app_kernel::SnippetsHost for FakeMixedEnvHost {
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

impl TickHost for FakeMixedEnvHost {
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
        std::mem::take(&mut self.layout_dirty)
    }

    fn schedule_async_persist(&mut self) {}

    fn open_host_pane(
        &mut self,
        host_id: HostId,
        target: OpenHostTarget,
    ) -> Result<OpenHostPaneOutcome, String> {
        let (label, env) = self
            .catalog
            .get(&host_id)
            .cloned()
            .ok_or_else(|| format!("unknown host {host_id:?}"))?;

        match target {
            OpenHostTarget::CurrentTabSplit => {
                let anchor = self.layout.focused_pane_id.unwrap_or(PaneId(1));
                let out = self
                    .layout
                    .split_pane(anchor, SplitAxis::Horizontal)
                    .ok_or_else(|| "failed to split pane".to_owned())?;
                self.summaries.insert(
                    out.new_pane_id,
                    PaneSummary {
                        pane_id: out.new_pane_id,
                        tab_id: out.tab_id,
                        host_id,
                        host_label: label,
                        environment: env,
                        title: "shell".to_owned(),
                        cwd: None,
                        connected: true,
                    },
                );
                Ok(OpenHostPaneOutcome {
                    host_id,
                    tab_id: out.tab_id,
                    pane_id: out.new_pane_id,
                    split_id: Some(out.split_id),
                    parent_pane_id: Some(anchor),
                    split_axis: Some(SplitAxis::Horizontal),
                    created_tab: false,
                    visibility: WorkspaceVisibilityDiff::default(),
                })
            }
            OpenHostTarget::NewTab => {
                let out = self.layout.create_tab(Some(label.clone()));
                self.summaries.insert(
                    out.pane_id,
                    PaneSummary {
                        pane_id: out.pane_id,
                        tab_id: out.tab_id,
                        host_id,
                        host_label: label,
                        environment: env,
                        title: "shell".to_owned(),
                        cwd: None,
                        connected: true,
                    },
                );
                Ok(OpenHostPaneOutcome {
                    host_id,
                    tab_id: out.tab_id,
                    pane_id: out.pane_id,
                    split_id: None,
                    parent_pane_id: None,
                    split_axis: None,
                    created_tab: true,
                    visibility: out.visibility,
                })
            }
        }
    }
}

#[test]
fn mixed_split_tab_derives_tokens_from_focused_pane_and_restores_immediately_on_switch_or_close() {
    let (mut host, dev_pane, prod_pane) = FakeMixedEnvHost::new_split_dev_and_prod();
    let mut state = AppState::from_layout(&host.workspace_layout());
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    // 1. Initial focus on left `dev` Pane inside a split Tab that ALSO contains a `prod` Pane:
    //    must derive clean neutral `dev` tokens (never coarse-grained per-Tab!).
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.focused_pane_id(), Some(dev_pane));
    assert_eq!(state.active_tokens.environment, Environment::Dev);
    assert_eq!(state.active_tokens.badge_label, "DEV");
    assert!(!state.active_tokens.is_warning_environment());
    assert!(state.active_tokens.warning_stripe_color.is_none());

    // 2. Focus switches to right `prod` Pane via `AppCommand::FocusPane` -> IMMEDIATELY derives
    //    `prod` warning tokens on that exact tick!
    state.push_input(TickInput::Command(AppCommand::FocusPane(prod_pane)));
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.focused_pane_id(), Some(prod_pane));
    assert_eq!(state.active_tokens.environment, Environment::Prod);
    assert_eq!(state.active_tokens.badge_label, "PROD");
    assert!(state.active_tokens.is_prod());
    assert!(state.active_tokens.is_warning_environment());
    assert!(state.active_tokens.warning_stripe_color.is_some());
    assert!(state.active_tokens.warning_banner_text.is_some());

    // 3. Cycle focus back to `dev` Pane via `FocusNextPane` -> IMMEDIATELY restores `dev` tokens!
    state.push_input(TickInput::Command(AppCommand::FocusNextPane {
        reverse: false,
    }));
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.focused_pane_id(), Some(dev_pane));
    assert_eq!(state.active_tokens.environment, Environment::Dev);
    assert!(!state.active_tokens.is_warning_environment());
    assert!(state.active_tokens.warning_stripe_color.is_none());

    // 4. Click inside `prod` Pane viewport (`PanePointerDown`) -> IMMEDIATELY derives `prod`!
    state.push_input(TickInput::PanePointerDown {
        pane_id: prod_pane,
        x_pt: 24.0,
        y_pt: 24.0,
        button: MouseButton::Left,
        mods: TerminalModifiers::NONE,
        clicks: 1,
    });
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.focused_pane_id(), Some(prod_pane));
    assert_eq!(state.active_tokens.environment, Environment::Prod);
    assert!(state.active_tokens.is_prod());

    // 5. Close focused `prod` Pane -> focus falls back to `dev` Pane and IMMEDIATELY restores `dev`!
    state.push_input(TickInput::Command(AppCommand::ClosePane(prod_pane)));
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.focused_pane_id(), Some(dev_pane));
    assert_eq!(state.active_tokens.environment, Environment::Dev);
    assert!(!state.active_tokens.is_warning_environment());
    assert!(state.active_tokens.warning_stripe_color.is_none());
}

#[test]
fn opening_prod_host_split_in_dev_tab_and_switching_tabs_tracks_focused_pane_strictly() {
    let (mut host, dev_pane) = FakeMixedEnvHost::new_single_dev_with_catalog();
    let mut state = AppState::from_layout(&host.workspace_layout());
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.active_tokens.environment, Environment::Dev);

    // Open `prod` Host into a split inside Tab 1 -> focuses new `prod` Pane and immediately activates `Prod`.
    state.push_input(TickInput::Command(AppCommand::OpenHostPane {
        host_id: HostId(20),
        target: OpenHostTarget::CurrentTabSplit,
    }));
    run_tick(&mut state, &mut host, &frame);
    let prod_pane = state.focused_pane_id().expect("prod pane");
    assert_ne!(prod_pane, dev_pane);
    assert_eq!(state.active_tokens.environment, Environment::Prod);

    // Refocus `dev` Pane inside Tab 1 (while `prod` Pane stays visible in the same Tab!) -> restores `Dev`.
    state.push_input(TickInput::Command(AppCommand::FocusPane(dev_pane)));
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.focused_pane_id(), Some(dev_pane));
    assert_eq!(state.active_tokens.environment, Environment::Dev);

    // Open `staging` Host in a new Tab 2 -> immediately derives `Staging`.
    state.push_input(TickInput::Command(AppCommand::OpenHostPane {
        host_id: HostId(30),
        target: OpenHostTarget::NewTab,
    }));
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.active_tokens.environment, Environment::Staging);
    assert!(state.active_tokens.is_warning_environment());
    assert!(!state.active_tokens.is_prod());

    // Switch back to Tab 1 (whose focused Pane is `dev_pane`, even though `prod_pane` is also in Tab 1)
    // -> MUST derive `Dev`, proving strict per-Pane derivation!
    state.push_input(TickInput::Command(AppCommand::SwitchTab(TabId(1))));
    run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.focused_pane_id(), Some(dev_pane));
    assert_eq!(state.active_tokens.environment, Environment::Dev);
}

#[test]
fn standalone_phase_derive_projects_external_focus_and_dark_mode_changes() {
    let (mut host, dev_pane, prod_pane) = FakeMixedEnvHost::new_split_dev_and_prod();
    let mut state = AppState::from_layout(&host.workspace_layout());

    host.set_focused_pane(prod_pane);
    assert!(phase_derive(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.0,
            dark: true,
        }
    ));
    assert_eq!(state.active_tokens.environment, Environment::Prod);
    assert!(state.active_tokens.dark);

    // Light mode transition on the same focused `prod` Pane updates tokens cleanly.
    assert!(phase_derive(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.1,
            dark: false,
        }
    ));
    assert_eq!(state.active_tokens.environment, Environment::Prod);
    assert!(!state.active_tokens.dark);

    // External focus change back to `dev` Pane restores `Dev` tokens in light mode.
    host.set_focused_pane(dev_pane);
    assert!(phase_derive(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: 0.2,
            dark: false,
        }
    ));
    assert_eq!(state.active_tokens.environment, Environment::Dev);
    assert!(!state.active_tokens.dark);
}

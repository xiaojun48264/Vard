use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, AppEvent, CommandBatchSource, Environment, HostId, HostSummary, MetricsHost,
    MetricsSample, MetricsTarget, PaneId, PaneSummary, PtySendResult, SftpEvent, SftpHost,
    SnippetDraft, SnippetId, SnippetSummary, SnippetsHost, TabId, TerminalHost, VaultHost,
    VaultLockState, VaultStatusProjection, VaultUnlockMode, WorkspaceHost, WorkspaceSummary,
};
use bytes::Bytes;
use feature_snippets::{
    SNIPPETS_BROADCAST_BTN_KEY, SNIPPETS_EDITOR_BODY_AREA_KEY, SNIPPETS_EDITOR_CANCEL_BTN_KEY,
    SNIPPETS_EDITOR_NAME_INPUT_KEY, SNIPPETS_EDITOR_PANEL_KEY, SNIPPETS_EDITOR_SAVE_BTN_KEY,
    SNIPPETS_EDITOR_TAGS_INPUT_KEY, SNIPPETS_LIST_KEY, SNIPPETS_NEW_BTN_KEY, SNIPPETS_PANEL_KEY,
    SNIPPETS_PREVIEW_AREA_KEY, SNIPPETS_SELECT_ALL_BTN_KEY, SNIPPETS_SEND_SINGLE_BTN_KEY,
    SNIPPETS_TARGETS_ROW_KEY, SNIPPETS_VAR_INPUT_KEY, SNIPPETS_VAR_PILLS_ROW_KEY, SnippetsAction,
    snippet_target_pane_key, snippet_var_pill_key,
};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use tempfile::TempDir;
use vard_desktop::tick::{
    AppState, FrameCtx, PENDING_PTY_OUTBOUND_CAPACITY, PERSIST_DEBOUNCE_SECS, TickHost, TickInput,
    run_tick,
};
use vard_desktop::vault_runtime::VaultBootstrapConfig;
use vard_desktop::{DesktopApp, DesktopHost, SNIPPETS_TOGGLE_BUTTON_KEY, on_key, view};
use vault_core::{Argon2Params, InMemorySecretStore, SnippetRecord, VaultSession};
use vt_core::{
    GridPos, PtyOutbound, RenderSnapshot, TerminalKey, TerminalModifiers, VtControl, VtEffectEvent,
};

struct FakeSnippetsTickHost {
    panes: BTreeMap<PaneId, PaneSummary>,
    focused: Option<PaneId>,
    snippets: Vec<SnippetSummary>,
    next_snippet_id: u64,
    pty_modes: BTreeMap<PaneId, PtySendResult>,
    sent_pty: Vec<(PaneId, PtyOutbound)>,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
    vault_dirty: bool,
}

impl FakeSnippetsTickHost {
    fn three_panes() -> Self {
        let mut panes = BTreeMap::new();
        panes.insert(
            PaneId(1),
            PaneSummary {
                pane_id: PaneId(1),
                tab_id: TabId(1),
                host_id: HostId(10),
                host_label: "dev-api-01".to_owned(),
                environment: Environment::Dev,
                title: "bash".to_owned(),
                cwd: Some("/srv/app".to_owned()),
                connected: true,
            },
        );
        panes.insert(
            PaneId(2),
            PaneSummary {
                pane_id: PaneId(2),
                tab_id: TabId(1),
                host_id: HostId(20),
                host_label: "prod-web-01".to_owned(),
                environment: Environment::Prod,
                title: "bash".to_owned(),
                cwd: Some("/var/www".to_owned()),
                connected: true,
            },
        );
        panes.insert(
            PaneId(3),
            PaneSummary {
                pane_id: PaneId(3),
                tab_id: TabId(1),
                host_id: HostId(21),
                host_label: "prod-web-02".to_owned(),
                environment: Environment::Prod,
                title: "bash".to_owned(),
                cwd: Some("/var/www".to_owned()),
                connected: true,
            },
        );
        Self {
            panes,
            focused: Some(PaneId(1)),
            snippets: vec![SnippetSummary {
                id: SnippetId(1),
                name: "Tail Service".to_owned(),
                body: "journalctl -u {{svc}} -n {{lines=50}}".to_owned(),
                tags: vec!["ops".to_owned()],
                group_id: None,
            }],
            next_snippet_id: 2,
            pty_modes: BTreeMap::new(),
            sent_pty: Vec::new(),
            commands: VecDeque::new(),
            events: Vec::new(),
            vault_dirty: false,
        }
    }
}

impl TerminalHost for FakeSnippetsTickHost {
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

impl WorkspaceHost for FakeSnippetsTickHost {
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

impl VaultHost for FakeSnippetsTickHost {
    fn prod_read_only_default(&self) -> bool {
        false
    }
    fn vault_status(&self) -> VaultStatusProjection {
        VaultStatusProjection {
            lock_state: VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            },
            host_count: 3,
            snippet_count: self.snippets.len(),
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
    fn snippet_summaries(&self) -> Vec<SnippetSummary> {
        self.snippets.clone()
    }
    fn upsert_snippet(&mut self, draft: SnippetDraft) -> Result<SnippetId, String> {
        if let Some(id) = draft.id
            && let Some(existing) = self.snippets.iter_mut().find(|s| s.id == id)
        {
            existing.name = draft.name;
            existing.body = draft.body;
            existing.tags = draft.tags;
            existing.group_id = draft.group_id;
            return Ok(id);
        }
        let id = SnippetId(self.next_snippet_id);
        self.next_snippet_id += 1;
        self.snippets.push(SnippetSummary {
            id,
            name: draft.name,
            body: draft.body,
            tags: draft.tags,
            group_id: draft.group_id,
        });
        Ok(id)
    }
    fn delete_snippet(&mut self, snippet_id: SnippetId) -> Result<bool, String> {
        let before = self.snippets.len();
        self.snippets.retain(|s| s.id != snippet_id);
        Ok(self.snippets.len() != before)
    }
    fn mark_vault_dirty(&mut self) {
        self.vault_dirty = true;
    }
    fn mark_vard_ssh_config_dirty(&mut self) {}
}

impl app_kernel::HostExplorerHost for FakeSnippetsTickHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl SftpHost for FakeSnippetsTickHost {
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

impl MetricsHost for FakeSnippetsTickHost {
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

impl SnippetsHost for FakeSnippetsTickHost {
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

impl app_kernel::TunnelHost for FakeSnippetsTickHost {
    fn drain_tunnel_events(&mut self) -> Vec<app_kernel::TunnelEvent> {
        Vec::new()
    }

    fn focused_tunnel_host(&self) -> Option<(HostId, String)> {
        let pid = self.focused?;
        let summary = self.panes.get(&pid)?;
        Some((summary.host_id, summary.host_label.clone()))
    }

    fn push_tunnel_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }

    fn emit_tunnel_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl TickHost for FakeSnippetsTickHost {
    fn send_vt_control(&mut self, _pane_id: PaneId, _ctrl: VtControl) -> bool {
        true
    }
    fn try_send_pty(&mut self, pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult {
        if !self.panes.contains_key(&pane_id) {
            return PtySendResult::Disconnected;
        }
        let mode = self
            .pty_modes
            .get(&pane_id)
            .copied()
            .unwrap_or(PtySendResult::Sent);
        if mode == PtySendResult::Sent {
            self.sent_pty.push((pane_id, outbound));
        }
        mode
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
    fn take_vault_dirty(&mut self) -> bool {
        std::mem::take(&mut self.vault_dirty)
    }
    fn schedule_async_persist(&mut self) {}
}

#[test]
fn tick_single_and_broadcast_fanout_filters_closed_panes_and_traps_input() {
    let mut host = FakeSnippetsTickHost::three_panes();
    let mut state = AppState::new(PaneId(1));
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    // Open Snippets panel via canonical AppCommand -> captures keyboard/paste/IME input.
    state.push_input(TickInput::Command(AppCommand::ToggleSnippetsPanel));
    assert!(run_tick(&mut state, &mut host, &frame));
    assert!(state.snippets.panel_open());
    assert!(state.snippets.captures_input());
    // Next tick derives snippet & pane summaries cleanly.
    let _ = run_tick(&mut state, &mut host, &frame);
    assert_eq!(state.snippets.snippets().len(), 1);
    assert_eq!(state.snippets.panes().len(), 3);

    // Fill `svc` and `lines` via TickInput::Key / Paste / ImeCommit -> ZERO bytes leak to PTY!
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("nginx".to_owned()),
        mods: TerminalModifiers::default(),
    });
    state.push_input(TickInput::Key {
        key: TerminalKey::Tab,
        mods: TerminalModifiers::default(),
    });
    state.push_input(TickInput::Key {
        key: TerminalKey::Backspace,
        mods: TerminalModifiers::default(),
    });
    state.push_input(TickInput::Key {
        key: TerminalKey::Backspace,
        mods: TerminalModifiers::default(),
    });
    state.push_input(TickInput::Paste("120".to_owned()));
    assert!(run_tick(&mut state, &mut host, &frame));
    assert!(
        host.sent_pty.is_empty(),
        "typing/pasting inside Snippets panel must NEVER leak to remote PTY"
    );

    // Explicit Single-Pane dispatch -> fans out to focused PaneId(1) only.
    state.push_input(TickInput::Snippets(SnippetsAction::DispatchSingle));
    assert!(run_tick(&mut state, &mut host, &frame));
    let expected = Bytes::from_static(b"journalctl -u nginx -n 120\n");
    assert_eq!(
        host.sent_pty,
        vec![(PaneId(1), PtyOutbound::Bytes(expected.clone()))]
    );
    assert!(host.events.contains(&AppEvent::CommandBatchDispatched {
        targets: vec![PaneId(1)],
        skipped_targets: Vec::new(),
        payload_len: expected.len(),
        source: CommandBatchSource::SnippetSingle,
    }));

    // Multi-Pane broadcast with one closed Pane (PaneId(2)) and duplicate PaneId(3):
    // closed Pane is safely filtered without error / PtyDisconnected, duplicates sent once.
    host.sent_pty.clear();
    host.events.clear();
    host.panes.remove(&PaneId(2));
    state.push_input(TickInput::Command(AppCommand::SendCommandBatch {
        targets: vec![PaneId(1), PaneId(2), PaneId(3), PaneId(3)],
        payload: expected.clone(),
        source: CommandBatchSource::SnippetBroadcast,
    }));
    assert!(run_tick(&mut state, &mut host, &frame));

    assert_eq!(
        host.sent_pty,
        vec![
            (PaneId(1), PtyOutbound::Bytes(expected.clone())),
            (PaneId(3), PtyOutbound::Bytes(expected.clone())),
        ]
    );
    assert!(
        !host
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::PtyDisconnected { .. })),
        "closed target pane must be filtered cleanly without PtyDisconnected error"
    );
    assert!(host.events.contains(&AppEvent::CommandBatchDispatched {
        targets: vec![PaneId(1), PaneId(3)],
        skipped_targets: vec![PaneId(2)],
        payload_len: expected.len(),
        source: CommandBatchSource::SnippetBroadcast,
    }));
}

#[test]
fn tick_broadcast_respects_nonblocking_backpressure_without_head_of_line_blocking() {
    let mut host = FakeSnippetsTickHost::three_panes();
    host.pty_modes.insert(PaneId(1), PtySendResult::Full);
    host.pty_modes.insert(PaneId(2), PtySendResult::Sent);
    host.pty_modes.insert(PaneId(3), PtySendResult::Full);

    let mut state = AppState::new(PaneId(1));
    let frame = FrameCtx {
        now_secs: 0.0,
        dark: true,
    };

    let payload = Bytes::from_static(b"uptime\n");
    state.push_input(TickInput::Command(AppCommand::SendCommandBatch {
        targets: vec![PaneId(1), PaneId(2), PaneId(3)],
        payload: payload.clone(),
        source: CommandBatchSource::SnippetBroadcast,
    }));
    assert!(run_tick(&mut state, &mut host, &frame));

    // Pane 2 received immediately; Panes 1 and 3 queued non-blockingly in bounded retry queue.
    assert_eq!(
        host.sent_pty,
        vec![(PaneId(2), PtyOutbound::Bytes(payload.clone()))]
    );
    assert_eq!(state.pending_pty_outbound_len(), 2);

    // Unblock Pane 3 while Pane 1 remains Full -> Pane 3 flushes without HoL blocking from Pane 1!
    host.pty_modes.insert(PaneId(3), PtySendResult::Sent);
    assert!(run_tick(&mut state, &mut host, &frame));
    assert_eq!(
        host.sent_pty,
        vec![
            (PaneId(2), PtyOutbound::Bytes(payload.clone())),
            (PaneId(3), PtyOutbound::Bytes(payload.clone())),
        ]
    );
    assert_eq!(state.pending_pty_outbound_len(), 1);

    // Unblock Pane 1 -> drains final queued message.
    host.pty_modes.insert(PaneId(1), PtySendResult::Sent);
    assert!(run_tick(&mut state, &mut host, &frame));
    assert_eq!(state.pending_pty_outbound_len(), 0);
    assert_eq!(host.sent_pty.len(), 3);

    // Bounded queue enforcement: overflowing pending_pty_outbound drops cleanly & emits PtyBackpressure.
    host.pty_modes.insert(PaneId(1), PtySendResult::Full);
    host.events.clear();
    for _ in 0..(PENDING_PTY_OUTBOUND_CAPACITY + 3) {
        state.push_input(TickInput::Command(AppCommand::SendCommandBatch {
            targets: vec![PaneId(1)],
            payload: payload.clone(),
            source: CommandBatchSource::SnippetSingle,
        }));
    }
    assert!(run_tick(&mut state, &mut host, &frame));
    assert_eq!(
        state.pending_pty_outbound_len(),
        PENDING_PTY_OUTBOUND_CAPACITY
    );
    assert_eq!(state.total_backpressure_drops(), 3);
    assert!(
        host.events
            .contains(&AppEvent::PtyBackpressure { pane_id: PaneId(1) })
    );
}

#[test]
fn desktop_vault_persists_snippet_crud_roundtrip_off_ui_thread() {
    let tmp = TempDir::new().expect("tempdir");
    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    let config = VaultBootstrapConfig {
        vault_path: vault_path.clone(),
        home_dir: tmp.path().join("home"),
        secret_store: secret_store.clone(),
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let mut host = DesktopHost::new_with_vault(PaneId(1), "local-dev", Environment::Dev, config);
    let mut state = AppState::from_layout(&host.workspace_layout());
    let mut now = 0.0;

    // Create two snippets and update one, then delete the second.
    state.push_input(TickInput::Snippets(SnippetsAction::SaveDraft(
        SnippetDraft {
            id: None,
            name: "Check Disk".to_owned(),
            body: "df -h {{mount=/}}".to_owned(),
            tags: vec!["disk".to_owned()],
            group_id: None,
        },
    )));
    state.push_input(TickInput::Snippets(SnippetsAction::SaveDraft(
        SnippetDraft {
            id: None,
            name: "Temporary".to_owned(),
            body: "echo temp".to_owned(),
            tags: Vec::new(),
            group_id: None,
        },
    )));
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: now,
            dark: true,
        },
    );
    assert_eq!(host.snippet_summaries().len(), 2);
    let kept_id = host.snippet_summaries()[0].id;
    let deleted_id = host.snippet_summaries()[1].id;

    state.push_input(TickInput::Snippets(SnippetsAction::SaveDraft(
        SnippetDraft {
            id: Some(kept_id),
            name: "Check Disk Space".to_owned(),
            body: "df -hT {{mount=/var}}".to_owned(),
            tags: vec!["disk".to_owned(), "ops".to_owned()],
            group_id: None,
        },
    )));
    state.push_input(TickInput::Snippets(SnippetsAction::DeleteSnippet(
        deleted_id,
    )));
    now += 0.1;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: now,
            dark: true,
        },
    );

    // Advance past 500ms debounce so Phase 4 (`Persist`) schedules async off-UI-thread atomic write.
    now += PERSIST_DEBOUNCE_SECS + 0.1;
    run_tick(
        &mut state,
        &mut host,
        &FrameCtx {
            now_secs: now,
            dark: true,
        },
    );

    let deadline = Instant::now() + Duration::from_secs(3);
    let mut persisted = false;
    while Instant::now() < deadline {
        now += 0.02;
        run_tick(
            &mut state,
            &mut host,
            &FrameCtx {
                now_secs: now,
                dark: true,
            },
        );
        if host
            .drain_events_for_test()
            .contains(&AppEvent::VaultPersisted)
        {
            persisted = true;
            break;
        }
        std::thread::sleep(Duration::from_millis(15));
    }
    assert!(
        persisted,
        "expected VaultPersisted after debounced Snippet CRUD"
    );

    // Reopen encrypted Vault from disk and verify exact persisted SnippetRecord!
    let reopened = VaultSession::open(&vault_path, secret_store, 10.0).expect("reopen vault");
    let data = reopened.data().expect("unlocked");
    assert_eq!(data.snippets.len(), 1);
    assert_eq!(data.snippets[0].id, kept_id);
    assert_eq!(data.snippets[0].name, "Check Disk Space");
    assert_eq!(data.snippets[0].body, "df -hT {{mount=/var}}");
    assert_eq!(data.snippets[0].tags, vec!["disk", "ops"]);

    // Verify SNIPPETS_TOGGLE_BUTTON_KEY is exported for headless integration tests.
    assert_eq!(SNIPPETS_TOGGLE_BUTTON_KEY, "vard-snippets-toggle-btn");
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
    if rt.state.app_state.needs_derive() {
        *t += 1.0 / 60.0;
        rt.state.step_tick_for_test(*t);
        rt.frame(*t);
    }
}

#[test]
fn headless_desktop_snippets_panel_renders_pills_broadcasts_and_toggles_within_bounds() {
    let tmp = TempDir::new().expect("tempdir");
    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());
    {
        let mut session =
            VaultSession::init_default(&vault_path, secret_store.clone(), 0.0).expect("init vault");
        let data = session.data_mut().expect("unlocked");
        data.snippets.push(SnippetRecord {
            id: SnippetId(1),
            name: "Tail Service Logs".to_owned(),
            body: "journalctl -u {{service}} -n {{lines=50}}".to_owned(),
            tags: vec!["ops".to_owned()],
            group_id: None,
        });
        session.save().expect("save vault");
    }

    let config = VaultBootstrapConfig {
        vault_path,
        home_dir: tmp.path().join("home"),
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    };

    let win_w = 1080.0;
    let win_h = 680.0;
    let mut rt = Runtime::new(
        DesktopApp::new_with_vault(config),
        view,
        (win_w, win_h),
        Env::new(true, 1.0),
    );
    rt.on_key = Some(on_key);
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.frame(t);

    // Split workspace into 2 Panes so multi-Pane broadcast has 2 live targets.
    rt.update(|app, _tx| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::SplitPane {
                pane_id: PaneId(1),
                axis: app_kernel::SplitAxis::Horizontal,
            }));
        app.step_tick_for_test(t);
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    rt.state.step_tick_for_test(t);
    t += 1.0 / 60.0;
    rt.frame(t);

    assert_within_window(&rt, SNIPPETS_TOGGLE_BUTTON_KEY, win_w, win_h);
    assert!(!rt.state.app_state.snippets.panel_open());
    assert!(rt.presented(SNIPPETS_PANEL_KEY).is_none());

    // Click Snippets toggle button -> opens collapsible panel strictly within window bounds.
    click_key(&mut rt, SNIPPETS_TOGGLE_BUTTON_KEY, &mut t);
    for _ in 0..45 {
        t += 1.0 / 60.0;
        rt.frame(t);
    }
    assert!(rt.state.app_state.snippets.panel_open());
    assert!(rt.state.app_state.snippets.captures_input());

    for key in [
        SNIPPETS_PANEL_KEY,
        SNIPPETS_NEW_BTN_KEY,
        SNIPPETS_LIST_KEY,
        SNIPPETS_PREVIEW_AREA_KEY,
        SNIPPETS_VAR_PILLS_ROW_KEY,
        SNIPPETS_VAR_INPUT_KEY,
        SNIPPETS_TARGETS_ROW_KEY,
        SNIPPETS_SELECT_ALL_BTN_KEY,
        SNIPPETS_SEND_SINGLE_BTN_KEY,
        SNIPPETS_BROADCAST_BTN_KEY,
    ] {
        assert_within_window(&rt, key, win_w, win_h);
    }
    assert_within_window(&rt, &snippet_var_pill_key("service"), win_w, win_h);
    assert_within_window(&rt, &snippet_var_pill_key("lines"), win_w, win_h);
    assert_within_window(&rt, &snippet_target_pane_key(PaneId(1)), win_w, win_h);
    assert_within_window(&rt, &snippet_target_pane_key(PaneId(2)), win_w, win_h);

    // Fill `service` via keyboard & Tab-cycle to `lines` -> updates active pill cleanly.
    rt.key(KeyEvent {
        key: Key::Text("nginx".to_owned()),
        mods: Mods::NONE,
    });
    rt.key(KeyEvent {
        key: Key::Tab,
        mods: Mods::NONE,
    });
    t += 1.0 / 60.0;
    rt.frame(t);
    assert_eq!(
        rt.state.app_state.snippets.variable_value("service"),
        "nginx"
    );
    assert_eq!(
        rt.state.app_state.snippets.active_variable_name(),
        Some("lines")
    );

    // Select all target Panes and click Broadcast -> delivers to both Panes cleanly!
    click_key(&mut rt, SNIPPETS_SELECT_ALL_BTN_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.snippets.selected_target_panes(),
        vec![PaneId(1), PaneId(2)]
    );
    click_key(&mut rt, SNIPPETS_BROADCAST_BTN_KEY, &mut t);
    assert_eq!(
        rt.state.app_state.snippets.render_command_payload(),
        "journalctl -u nginx -n 50\n"
    );

    // Open CRUD editor -> verify TextInput/TextArea form renders cleanly within bounds.
    click_key(&mut rt, SNIPPETS_NEW_BTN_KEY, &mut t);
    assert!(rt.state.app_state.snippets.is_editor_open());
    for key in [
        SNIPPETS_EDITOR_PANEL_KEY,
        SNIPPETS_EDITOR_NAME_INPUT_KEY,
        SNIPPETS_EDITOR_TAGS_INPUT_KEY,
        SNIPPETS_EDITOR_BODY_AREA_KEY,
        SNIPPETS_EDITOR_SAVE_BTN_KEY,
        SNIPPETS_EDITOR_CANCEL_BTN_KEY,
    ] {
        assert_within_window(&rt, key, win_w, win_h);
    }

    // Click Snippets toggle button again -> collapses panel cleanly.
    click_key(&mut rt, SNIPPETS_TOGGLE_BUTTON_KEY, &mut t);
    for _ in 0..45 {
        t += 1.0 / 60.0;
        rt.frame(t);
    }
    assert!(!rt.state.app_state.snippets.panel_open());
    assert!(rt.presented(SNIPPETS_PANEL_KEY).is_none());
}

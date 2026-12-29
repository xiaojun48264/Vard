use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, AppEvent, CommandBatchSource, Environment, HostExplorerHost, HostId, HostSummary,
    MetricsHost, MetricsSample, MetricsTarget, PaneId, PaneSummary, PtySendResult, SftpEvent,
    SftpHost, SnippetSummary, SnippetsHost, SplitAxis, TabId, TerminalHost, TunnelEvent,
    TunnelHost, VaultHost, VaultLockState, VaultStatusProjection, VaultUnlockMode, WorkspaceHost,
    WorkspaceSummary,
};
use bytes::Bytes;
use plugin_runtime::{PluginRuntime, PluginRuntimeConfig};
use rune::{Env, Key, KeyEvent, Mods, Runtime};
use vard_desktop::danger_dialog::{
    DANGER_DIALOG_CANCEL_BTN_KEY, DANGER_DIALOG_COMMAND_KEY, DANGER_DIALOG_CONFIRM_BTN_KEY,
    DANGER_DIALOG_PANEL_KEY, DANGER_DIALOG_TARGETS_KEY, DangerDialogAction,
    danger_dialog_target_key,
};
use vard_desktop::plugin_launch::PluginLaunchConfig;
use vard_desktop::tick::{AppState, FrameCtx, TickHost, TickInput, run_tick};
use vard_desktop::{DesktopApp, on_key, view};
use vt_core::{
    GridPos, PtyOutbound, RenderSnapshot, TerminalKey, TerminalModifiers, VtControl, VtEffectEvent,
};

struct FakeDangerHost {
    panes: BTreeMap<PaneId, PaneSummary>,
    focused: Option<PaneId>,
    dirty_snapshots: BTreeMap<PaneId, RenderSnapshot>,
    strict_panes: BTreeMap<PaneId, bool>,
    sent_pty: Vec<(PaneId, PtyOutbound)>,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
}

impl FakeDangerHost {
    fn single_pane(environment: Environment) -> Self {
        let mut panes = BTreeMap::new();
        panes.insert(
            PaneId(1),
            PaneSummary {
                pane_id: PaneId(1),
                tab_id: TabId(1),
                host_id: HostId(100),
                host_label: match environment {
                    Environment::Prod => "prod-db-01".to_owned(),
                    Environment::Staging => "staging-api-01".to_owned(),
                    Environment::Dev => "dev-box-01".to_owned(),
                },
                environment,
                title: "bash".to_owned(),
                cwd: Some("/srv".to_owned()),
                connected: true,
            },
        );
        Self {
            panes,
            focused: Some(PaneId(1)),
            dirty_snapshots: BTreeMap::new(),
            strict_panes: BTreeMap::new(),
            sent_pty: Vec::new(),
            commands: VecDeque::new(),
            events: Vec::new(),
        }
    }

    fn mixed_three_panes() -> Self {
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
                cwd: Some("/srv/dev".to_owned()),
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
                host_label: "prod-db-01".to_owned(),
                environment: Environment::Prod,
                title: "bash".to_owned(),
                cwd: Some("/var/lib/pg".to_owned()),
                connected: true,
            },
        );
        Self {
            panes,
            focused: Some(PaneId(1)),
            dirty_snapshots: BTreeMap::new(),
            strict_panes: BTreeMap::new(),
            sent_pty: Vec::new(),
            commands: VecDeque::new(),
            events: Vec::new(),
        }
    }

    fn set_snapshot(&mut self, pane_id: PaneId, snap: RenderSnapshot) {
        self.dirty_snapshots.insert(pane_id, snap);
    }
}

impl TerminalHost for FakeDangerHost {
    fn take_dirty_snapshot(&mut self, pane_id: PaneId) -> Option<RenderSnapshot> {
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

impl WorkspaceHost for FakeDangerHost {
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

impl VaultHost for FakeDangerHost {
    fn prod_read_only_default(&self) -> bool {
        // Danger Guard tests exercise an explicitly writable prod Pane; read-only lock behavior
        // is covered separately in prod_guardrails_seams.
        false
    }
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
    fn host_summaries(&self) -> Vec<HostSummary> {
        Vec::new()
    }
    fn snippet_summaries(&self) -> Vec<SnippetSummary> {
        Vec::new()
    }
    fn mark_vault_dirty(&mut self) {}
    fn mark_vard_ssh_config_dirty(&mut self) {}
}

impl HostExplorerHost for FakeDangerHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl SftpHost for FakeDangerHost {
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

impl MetricsHost for FakeDangerHost {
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

impl TunnelHost for FakeDangerHost {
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

impl SnippetsHost for FakeDangerHost {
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

impl TickHost for FakeDangerHost {
    fn send_vt_control(&mut self, _pane_id: PaneId, _ctrl: VtControl) -> bool {
        true
    }
    fn try_send_pty(&mut self, pane_id: PaneId, outbound: PtyOutbound) -> PtySendResult {
        self.sent_pty.push((pane_id, outbound));
        PtySendResult::Sent
    }
    fn request_copy_selection(&mut self, _pane_id: PaneId, _start: GridPos, _end: GridPos) -> bool {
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
    fn is_pane_strict_danger_guard(&self, pane_id: PaneId) -> bool {
        self.strict_panes.get(&pane_id).copied().unwrap_or(false)
    }
}

fn frame(now_secs: f64) -> FrameCtx {
    FrameCtx {
        now_secs,
        dark: true,
    }
}

#[test]
fn primary_screen_tab_completed_rm_rf_blocks_enter_until_explicit_confirm_and_cancel_sends_zero_bytes()
 {
    let mut host = FakeDangerHost::single_pane(Environment::Prod);
    let mut state = AppState::new(PaneId(1));

    // Simulate remote Tab completion or Ctrl+R history recall reflected in RenderSnapshot.
    host.set_snapshot(
        PaneId(1),
        RenderSnapshot {
            cols: 80,
            rows: 24,
            is_alt_screen: false,
            osc133_command_active: true,
            current_command_line: Some("rm -rf /".to_owned()),
            ..RenderSnapshot::default()
        },
    );

    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(1.0));

    assert!(
        state.danger_dialog.is_open(),
        "Danger Guard dialog must open for primary-screen `rm -rf /`"
    );
    assert!(
        host.sent_pty.is_empty(),
        "blocked Enter must send ZERO bytes to tx_pty_input"
    );
    assert!(host.events.iter().any(|e| matches!(
        e,
        AppEvent::DangerGuardBlocked {
            source: CommandBatchSource::TerminalEnter,
            ..
        }
    )));

    // Input trapping: typing, Enter, Paste, and IME commit while dialog is open MUST NOT confirm
    // or leak bytes to PTY!
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::NONE,
    });
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("y".to_owned()),
        mods: TerminalModifiers::NONE,
    });
    state.push_input(TickInput::Paste("leaked".to_owned()));
    state.push_input(TickInput::ImeCommit("中文".to_owned()));
    run_tick(&mut state, &mut host, &frame(1.1));
    assert!(
        state.danger_dialog.is_open(),
        "pressing Enter or typing while danger dialog is open must NOT auto-confirm"
    );
    assert!(
        host.sent_pty.is_empty(),
        "modal danger dialog must trap all key/paste/IME input without leaking to PTY"
    );

    // Safe default Cancel (via Escape): closes dialog and sends ZERO bytes.
    state.push_input(TickInput::Key {
        key: TerminalKey::Escape,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(1.2));
    assert!(!state.danger_dialog.is_open());
    assert!(
        host.sent_pty.is_empty(),
        "Cancel must send ZERO bytes to tx_pty_input"
    );
    assert!(
        host.events
            .iter()
            .any(|e| matches!(e, AppEvent::DangerGuardCancelled { .. }))
    );

    // Pressing Enter again re-triggers dialog; explicit ConfirmExecute dispatches `\r`.
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(1.3));
    assert!(state.danger_dialog.is_open());
    assert!(host.sent_pty.is_empty());

    state.push_input(TickInput::DangerDialog(DangerDialogAction::ConfirmExecute));
    run_tick(&mut state, &mut host, &frame(1.4));
    assert!(!state.danger_dialog.is_open());
    assert_eq!(
        host.sent_pty,
        vec![(PaneId(1), PtyOutbound::Bytes(Bytes::from_static(b"\r")))]
    );
    assert!(
        host.events
            .iter()
            .any(|e| matches!(e, AppEvent::DangerGuardConfirmed { .. }))
    );
}

#[test]
fn alt_screen_vim_htop_zero_false_positives_while_tmux_paste_osc133_and_strict_prod_block() {
    let mut host = FakeDangerHost::single_pane(Environment::Prod);
    let mut state = AppState::new(PaneId(1));

    // 1. Alternate Screen (vim / htop) without OSC 133 and without strict mode: Enter passes through!
    host.set_snapshot(
        PaneId(1),
        RenderSnapshot {
            cols: 80,
            rows: 24,
            is_alt_screen: true,
            bracketed_paste_mode: true,
            osc133_command_active: false,
            current_command_line: Some("rm -rf /".to_owned()),
            ..RenderSnapshot::default()
        },
    );
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(1.0));
    assert!(
        !state.danger_dialog.is_open(),
        "Enter inside vim/htop Alternate Screen must have ZERO false positives"
    );
    assert_eq!(
        host.sent_pty,
        vec![(PaneId(1), PtyOutbound::Bytes(Bytes::from_static(b"\r")))]
    );
    host.sent_pty.clear();

    // 2. Alternate Screen (tmux) Paste of `rm -rf /` is ALWAYS blocked!
    state.push_input(TickInput::Paste("rm -rf /".to_owned()));
    run_tick(&mut state, &mut host, &frame(1.1));
    assert!(
        state.danger_dialog.is_open(),
        "Paste in Alternate Screen (tmux) must ALWAYS trigger Danger Guard"
    );
    assert!(host.sent_pty.is_empty());

    // Confirming Paste dispatches the bracketed-paste encoded bytes.
    state.push_input(TickInput::DangerDialog(DangerDialogAction::ConfirmExecute));
    run_tick(&mut state, &mut host, &frame(1.2));
    assert!(!state.danger_dialog.is_open());
    assert_eq!(
        host.sent_pty,
        vec![(
            PaneId(1),
            PtyOutbound::Bytes(Bytes::from_static(b"\x1b[200~rm -rf /\x1b[201~"))
        )]
    );
    host.sent_pty.clear();

    // 3. Alternate Screen (tmux) Snippet dispatch is ALWAYS blocked!
    state.push_input(TickInput::Command(AppCommand::SendCommandBatch {
        targets: vec![PaneId(1)],
        payload: Bytes::from_static(b"DROP TABLE users;\r"),
        source: CommandBatchSource::SnippetSingle,
    }));
    run_tick(&mut state, &mut host, &frame(1.3));
    assert!(
        state.danger_dialog.is_open(),
        "Snippet in Alternate Screen (tmux) must ALWAYS trigger Danger Guard"
    );
    assert!(host.sent_pty.is_empty());
    state.push_input(TickInput::DangerDialog(DangerDialogAction::Cancel));
    run_tick(&mut state, &mut host, &frame(1.4));
    assert!(host.sent_pty.is_empty());

    // 4. Alternate Screen WITH OSC 133 passthrough (tmux forwarding OSC 133): Enter IS blocked!
    host.set_snapshot(
        PaneId(1),
        RenderSnapshot {
            cols: 80,
            rows: 24,
            is_alt_screen: true,
            osc133_command_active: true,
            current_command_line: Some("reboot".to_owned()),
            ..RenderSnapshot::default()
        },
    );
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(1.5));
    assert!(
        state.danger_dialog.is_open(),
        "Alternate Screen with OSC 133 passthrough must intercept Enter"
    );
    assert!(host.sent_pty.is_empty());
    state.push_input(TickInput::DangerDialog(DangerDialogAction::Cancel));
    run_tick(&mut state, &mut host, &frame(1.6));

    // 5. Alternate Screen WITHOUT OSC 133, WITH per-Host strict prod mode enabled: Enter IS blocked!
    host.set_snapshot(
        PaneId(1),
        RenderSnapshot {
            cols: 80,
            rows: 24,
            is_alt_screen: true,
            osc133_command_active: false,
            current_command_line: Some("rm -rf /var/lib/data".to_owned()),
            ..RenderSnapshot::default()
        },
    );
    host.strict_panes.insert(PaneId(1), true);
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(1.7));
    assert!(
        state.danger_dialog.is_open(),
        "Alternate Screen with per-Host strict prod mode must intercept Enter"
    );
    assert!(host.sent_pty.is_empty());
}

#[test]
fn multi_pane_broadcast_blocks_atomically_if_any_target_pane_triggers_and_lists_all_affected_panes()
{
    let mut host = FakeDangerHost::mixed_three_panes();
    let mut state = AppState::new(PaneId(1));

    // Custom rule that ONLY blocks `restart-cluster` on `prod` Environment panes (not `dev`),
    // proving atomic group blocking even when Pane 1 (dev) would allow and Pane 2/3 (prod) block!
    let prod_only_rule = r#"
module.exports = {
  checkCommand(ctx) {
    if (ctx.environment === "prod" && ctx.commandLine.includes("restart-cluster")) {
      return {
        action: "block",
        ruleId: "prod-cluster-restart",
        severity: "critical",
        reason: "Cluster restart blocked on production hosts",
        matchedText: "restart-cluster",
      };
    }
    return { action: "allow" };
  },
};
"#;
    state
        .plugin_runtime
        .reload_danger_guard_source(prod_only_rule)
        .expect("load prod-only rule");

    let payload = Bytes::from_static(b"restart-cluster --force\r");
    state.push_input(TickInput::Command(AppCommand::SendCommandBatch {
        targets: vec![PaneId(1), PaneId(2), PaneId(3)],
        payload: payload.clone(),
        source: CommandBatchSource::SnippetBroadcast,
    }));
    run_tick(&mut state, &mut host, &frame(2.0));

    // ATOMIC BLOCK: ZERO bytes sent to ANY pane (not even dev Pane 1)!
    assert!(
        host.sent_pty.is_empty(),
        "atomic broadcast block must send ZERO bytes to ALL target panes including dev Pane 1"
    );
    assert!(state.danger_dialog.is_open());

    let active = state
        .danger_dialog
        .active()
        .expect("active blocked broadcast");
    assert_eq!(active.rule_id, "prod-cluster-restart");
    assert_eq!(active.affected_panes.len(), 3);
    assert_eq!(active.affected_panes[0].pane_id, PaneId(1));
    assert_eq!(active.affected_panes[0].environment, Environment::Dev);
    assert!(!active.affected_panes[0].triggered);
    assert_eq!(active.affected_panes[1].pane_id, PaneId(2));
    assert_eq!(active.affected_panes[1].environment, Environment::Prod);
    assert!(active.affected_panes[1].triggered);
    assert_eq!(active.affected_panes[2].pane_id, PaneId(3));
    assert_eq!(active.affected_panes[2].environment, Environment::Prod);
    assert!(active.affected_panes[2].triggered);

    // Explicit ConfirmExecute dispatches the payload to ALL 3 live panes.
    state.push_input(TickInput::DangerDialog(DangerDialogAction::ConfirmExecute));
    run_tick(&mut state, &mut host, &frame(2.1));
    assert!(!state.danger_dialog.is_open());
    assert_eq!(
        host.sent_pty,
        vec![
            (PaneId(1), PtyOutbound::Bytes(payload.clone())),
            (PaneId(2), PtyOutbound::Bytes(payload.clone())),
            (PaneId(3), PtyOutbound::Bytes(payload)),
        ]
    );
}

#[test]
fn plugin_launch_config_parses_cli_flags_and_tick_ingests_hot_reload_off_ui_thread() {
    let args: Vec<String> = ["--plugin-hot", "--plugins-dir", "/opt/vard/plugins"]
        .into_iter()
        .map(str::to_owned)
        .collect();
    let cfg = PluginLaunchConfig::parse_from(&args, |_| None);
    assert!(cfg.hot_reload);
    assert_eq!(
        cfg.plugins_dir.as_deref(),
        Some(std::path::Path::new("/opt/vard/plugins"))
    );

    let env_cfg = PluginLaunchConfig::parse_from(&[], |var| match var {
        "VARD_PLUGIN_HOT" => Some("1".to_owned()),
        "VARD_PLUGINS_DIR" => Some("/srv/plugins".to_owned()),
        _ => None,
    });
    assert!(env_cfg.hot_reload);
    assert_eq!(
        env_cfg.plugins_dir.as_deref(),
        Some(std::path::Path::new("/srv/plugins"))
    );

    // End-to-end hot reload through run_tick (Ingest drains background watcher, React enforces rule).
    let temp = tempfile::tempdir().expect("temp plugins dir");
    let dg_dir = temp.path().join("danger-guard");
    std::fs::create_dir_all(&dg_dir).expect("create danger-guard dir");
    let entry_path = dg_dir.join("index.js");
    std::fs::write(
        &entry_path,
        "module.exports = { checkCommand() { return { action: 'allow' }; } };",
    )
    .expect("write initial permissive rule");

    let mut host = FakeDangerHost::single_pane(Environment::Prod);
    let runtime = PluginRuntime::new(PluginRuntimeConfig {
        plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: true,
        hot_reload_poll_interval: Duration::from_millis(20),
        ..PluginRuntimeConfig::default()
    })
    .expect("boot hot runtime");
    let mut state = AppState::new(PaneId(1)).with_plugin_runtime(runtime);

    // Hot-edit rule on disk to block `flush-cache-all`.
    std::fs::write(
        &entry_path,
        r#"
module.exports = {
  checkCommand(ctx) {
    if (ctx.commandLine.includes("flush-cache-all")) {
      return { action: "block", ruleId: "hot-flush", severity: "high", reason: "hot rule", matchedText: "flush-cache-all" };
    }
    return { action: "allow" };
  },
};
"#,
    )
    .expect("write updated rule");

    let deadline = Instant::now() + Duration::from_secs(3);
    while state.plugin_runtime.reload_generation() == 0 {
        run_tick(&mut state, &mut host, &frame(3.0));
        assert!(
            Instant::now() < deadline,
            "timed out waiting for Phase 1 Ingest to drain hot-reloaded plugin"
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    state.push_input(TickInput::Paste("flush-cache-all".to_owned()));
    run_tick(&mut state, &mut host, &frame(3.1));
    assert!(state.danger_dialog.is_open());
    assert_eq!(
        state.danger_dialog.active().map(|b| b.rule_id.as_str()),
        Some("hot-flush")
    );
    assert!(host.sent_pty.is_empty());
}

#[test]
fn headless_danger_guard_dialog_renders_within_bounds_highlights_prod_panes_and_handles_cancel_and_confirm()
 {
    let app = DesktopApp::new_loopback();
    let mut rt = Runtime::new(app, view, (1120.0, 720.0), Env::new(true, 1.0));
    rt.on_key = Some(on_key);
    rt.frame(0.0);

    // Split into 2 panes: Pane 1 (dev) and Pane 2 (prod).
    rt.update(|app, _tx| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::SplitPane {
                pane_id: PaneId(1),
                axis: SplitAxis::Horizontal,
            }));
        app.step_tick_for_test(0.1);
        app.host
            .set_pane_host_profile_for_test(PaneId(1), "dev-api-01", Environment::Dev);
        app.host
            .set_pane_host_profile_for_test(PaneId(2), "prod-db-01", Environment::Prod);
        // Operator explicitly unlocked the prod Pane so Danger Guard handles the broadcast.
        app.app_state.set_pane_read_only_lock(PaneId(2), false);
        app.step_tick_for_test(0.2);
    });
    rt.frame(0.25);

    // Trigger multi-pane dangerous broadcast across dev Pane 1 + prod Pane 2.
    rt.update(|app, _tx| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::SendCommandBatch {
                targets: vec![PaneId(1), PaneId(2)],
                payload: Bytes::from_static(b"rm -rf /\r"),
                source: CommandBatchSource::SnippetBroadcast,
            }));
        app.step_tick_for_test(0.3);
    });
    rt.frame(0.35);

    assert!(rt.state.app_state.danger_dialog.is_open());

    let ([x, y, w, h], _) = rt
        .presented(DANGER_DIALOG_PANEL_KEY)
        .expect("Danger Guard modal dialog panel must be mounted");
    assert!(w > 300.0 && h > 160.0, "unexpected dialog size: {w}x{h}");
    assert!(
        x >= -0.5 && y >= -0.5,
        "dialog clipped top/left: ({x}, {y})"
    );
    assert!(
        x + w <= 1120.5 && y + h <= 720.5,
        "dialog overflowed window bounds: [{x}, {y}, {w}, {h}]"
    );

    assert!(rt.find(DANGER_DIALOG_COMMAND_KEY).is_some());
    assert!(rt.find(DANGER_DIALOG_TARGETS_KEY).is_some());
    assert!(rt.find(&danger_dialog_target_key(PaneId(1))).is_some());
    assert!(rt.find(&danger_dialog_target_key(PaneId(2))).is_some());
    assert!(rt.find(DANGER_DIALOG_CANCEL_BTN_KEY).is_some());
    assert!(rt.find(DANGER_DIALOG_CONFIRM_BTN_KEY).is_some());

    // Pressing Escape via Rune key dispatch cancels safely and unmounts the modal.
    rt.key(KeyEvent {
        key: Key::Escape,
        mods: Mods::NONE,
    });
    rt.frame(0.45);
    assert!(!rt.state.app_state.danger_dialog.is_open());
    assert!(rt.find(DANGER_DIALOG_PANEL_KEY).is_none());

    // Re-trigger and press Confirm & Execute button in headless Rune!
    rt.update(|app, _tx| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::SendCommandBatch {
                targets: vec![PaneId(1), PaneId(2)],
                payload: Bytes::from_static(b"reboot\r"),
                source: CommandBatchSource::SnippetBroadcast,
            }));
        app.step_tick_for_test(0.5);
    });
    rt.frame(0.55);
    assert!(rt.state.app_state.danger_dialog.is_open());

    assert!(rt.find(DANGER_DIALOG_CONFIRM_BTN_KEY).is_some());
    rt.click(DANGER_DIALOG_CONFIRM_BTN_KEY);
    rt.frame(0.65);

    assert!(
        !rt.state.app_state.danger_dialog.is_open(),
        "clicking Confirm & Execute must close the Danger Guard dialog"
    );
}

#[test]
fn multiline_ime_commit_passes_through_danger_guard_and_blocks_high_risk_payload() {
    let mut host = FakeDangerHost::single_pane(Environment::Prod);
    let mut state = AppState::new(PaneId(1));

    // Start an IME preedit and commit a multi-line dangerous command containing `\n`.
    state.push_input(TickInput::ImePreedit {
        text: "rm -rf".to_owned(),
        cursor_range: Some((0, 6)),
    });
    state.push_input(TickInput::ImeCommit("rm -rf /\n".to_owned()));
    run_tick(&mut state, &mut host, &frame(1.0));

    assert!(
        state.danger_dialog.is_open(),
        "multi-line IME commit containing newline MUST pass through Danger Guard"
    );
    assert!(
        host.sent_pty.is_empty(),
        "blocked multi-line IME commit must transmit ZERO bytes before explicit confirmation"
    );
    assert!(
        state
            .terminal(PaneId(1))
            .expect("surface")
            .ime_preedit()
            .is_none(),
        "IME preedit must be cleared on commit even when Danger Guard blocks execution"
    );
    assert!(host.events.iter().any(|e| matches!(
        e,
        AppEvent::DangerGuardBlocked {
            source: CommandBatchSource::TerminalPaste,
            ..
        }
    )));
}

#[test]
fn background_auto_expect_output_line_is_suppressed_while_danger_dialog_is_open() {
    let mut host = FakeDangerHost::single_pane(Environment::Prod);
    let mut state = AppState::new(PaneId(1));

    // Enable auto-expect on the host and trigger a Danger Guard modal on primary screen.
    state.push_input(TickInput::Command(AppCommand::SetHostAutoExpect {
        host_id: HostId(100),
        enabled: true,
    }));
    host.set_snapshot(
        PaneId(1),
        RenderSnapshot {
            cols: 80,
            rows: 24,
            is_alt_screen: false,
            osc133_command_active: true,
            current_command_line: Some("rm -rf /".to_owned()),
            ..RenderSnapshot::default()
        },
    );
    state.push_input(TickInput::Key {
        key: TerminalKey::Enter,
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(1.0));
    assert!(state.danger_dialog.is_open());
    let original_preview = state
        .danger_dialog
        .active()
        .expect("active danger batch")
        .command_preview
        .clone();
    assert_eq!(original_preview, "rm -rf /");

    // While Danger Guard modal is open, background auto-expect output lines MUST NOT send bytes
    // or overwrite the active Danger Guard dialog.
    state.push_input(TickInput::Command(AppCommand::ProcessPaneOutputLine {
        pane_id: PaneId(1),
        line: "Select bastion host [1-3]:".to_owned(),
    }));
    run_tick(&mut state, &mut host, &frame(1.1));

    assert!(
        host.sent_pty.is_empty(),
        "background auto-expect MUST NOT transmit bytes while Danger Guard modal is open"
    );
    assert!(
        state.auto_expect_notice.is_none(),
        "background auto-expect must stay suppressed while Danger Guard modal is open"
    );
    assert_eq!(
        state
            .danger_dialog
            .active()
            .expect("original danger dialog must remain intact")
            .command_preview,
        original_preview
    );
}

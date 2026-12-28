use std::collections::{BTreeMap, VecDeque};
use std::time::{Duration, Instant};

use app_kernel::{
    AppCommand, AppEvent, CommandBatchSource, Environment, HostExplorerHost, HostId, HostSummary,
    MetricsHost, MetricsSample, MetricsTarget, PaneId, PaneSummary, PtySendResult, SftpEvent,
    SftpHost, SnippetSummary, SnippetsHost, TabId, TerminalHost, TunnelEvent, TunnelHost,
    VaultHost, VaultLockState, VaultStatusProjection, VaultUnlockMode, WorkspaceHost,
    WorkspaceSummary,
};
use bytes::Bytes;
use plugin_runtime::{AutoExpectRateLimitConfig, PluginRuntime, PluginRuntimeConfig};
use rune::{Env, Runtime};
use vard_desktop::tick::{AppState, FrameCtx, TickHost, TickInput, run_tick};
use vard_desktop::{AUTO_EXPECT_DISMISS_BTN_KEY, AUTO_EXPECT_NOTICE_KEY, DesktopApp, view};
use vt_core::{
    Cell, CellWidth, GridPos, PtyOutbound, RenderSnapshot, ViewportGrid, ViewportRow, VtControl,
    VtEffectEvent,
};

fn make_row(text: &str, cols: usize) -> ViewportRow {
    let mut cells = Vec::with_capacity(cols);
    for ch in text.chars() {
        let is_wide = !ch.is_ascii() && (ch as u32) >= 0x2E80;
        if is_wide {
            if cells.len() + 2 > cols {
                break;
            }
            cells.push(Cell {
                text: ch.to_string(),
                width: CellWidth::Wide,
                ..Cell::default()
            });
            cells.push(Cell {
                text: String::new(),
                width: CellWidth::WideTail,
                ..Cell::default()
            });
        } else {
            if cells.len() >= cols {
                break;
            }
            cells.push(Cell {
                text: ch.to_string(),
                width: CellWidth::Narrow,
                ..Cell::default()
            });
        }
    }
    while cells.len() < cols {
        cells.push(Cell::default());
    }
    ViewportRow {
        cells,
        wrapped: false,
    }
}

fn make_snapshot(
    cols: u16,
    rows: &[&str],
    dirty_rows: Vec<bool>,
    viewport_offset: usize,
    scrollback_len: usize,
) -> RenderSnapshot {
    RenderSnapshot {
        cols,
        rows: rows.len() as u16,
        viewport_offset,
        scrollback_len,
        dirty_rows,
        grid: ViewportGrid {
            rows: rows
                .iter()
                .map(|l| make_row(l, usize::from(cols)))
                .collect(),
            ..ViewportGrid::default()
        },
        ..RenderSnapshot::default()
    }
}

struct FakePluginsHost {
    panes: BTreeMap<PaneId, PaneSummary>,
    focused: Option<PaneId>,
    dirty_snapshots: BTreeMap<PaneId, RenderSnapshot>,
    vt_events: BTreeMap<PaneId, Vec<VtEffectEvent>>,
    ssh_events: Vec<ssh_core::SshEvent>,
    totp_codes: BTreeMap<HostId, String>,
    vt_controls: Vec<(PaneId, VtControl)>,
    sent_pty: Vec<(PaneId, PtyOutbound)>,
    commands: VecDeque<AppCommand>,
    events: Vec<AppEvent>,
}

impl FakePluginsHost {
    fn single_pane(environment: Environment) -> Self {
        let mut panes = BTreeMap::new();
        panes.insert(
            PaneId(1),
            PaneSummary {
                pane_id: PaneId(1),
                tab_id: TabId(1),
                host_id: HostId(77),
                host_label: "prod-bastion-01".to_owned(),
                environment,
                title: "bash".to_owned(),
                cwd: Some("/var/log".to_owned()),
                connected: true,
            },
        );
        Self {
            panes,
            focused: Some(PaneId(1)),
            dirty_snapshots: BTreeMap::new(),
            vt_events: BTreeMap::new(),
            ssh_events: Vec::new(),
            totp_codes: BTreeMap::new(),
            vt_controls: Vec::new(),
            sent_pty: Vec::new(),
            commands: VecDeque::new(),
            events: Vec::new(),
        }
    }

    fn push_snapshot(&mut self, pane_id: PaneId, snap: RenderSnapshot) {
        self.dirty_snapshots.insert(pane_id, snap);
    }

    fn push_vt_event(&mut self, pane_id: PaneId, ev: VtEffectEvent) {
        self.vt_events.entry(pane_id).or_default().push(ev);
    }

    fn output_line_controls(&self) -> Vec<(PaneId, bool)> {
        self.vt_controls
            .iter()
            .filter_map(|(pid, ctrl)| match ctrl {
                VtControl::SetOutputLineEnabled(enabled) => Some((*pid, *enabled)),
                _ => None,
            })
            .collect()
    }
}

impl TerminalHost for FakePluginsHost {
    fn take_dirty_snapshot(&mut self, pane_id: PaneId) -> Option<RenderSnapshot> {
        self.dirty_snapshots.remove(&pane_id)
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

impl WorkspaceHost for FakePluginsHost {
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

impl VaultHost for FakePluginsHost {
    fn prod_read_only_default(&self) -> bool {
        false
    }
    fn vault_status(&self) -> VaultStatusProjection {
        VaultStatusProjection {
            lock_state: VaultLockState::Unlocked {
                mode: VaultUnlockMode::Keyring,
            },
            host_count: 1,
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

impl HostExplorerHost for FakePluginsHost {
    fn push_command(&mut self, cmd: AppCommand) {
        self.commands.push_back(cmd);
    }
    fn emit_event(&mut self, event: AppEvent) {
        self.events.push(event);
    }
}

impl SftpHost for FakePluginsHost {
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

impl MetricsHost for FakePluginsHost {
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

impl TunnelHost for FakePluginsHost {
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

impl SnippetsHost for FakePluginsHost {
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

impl TickHost for FakePluginsHost {
    fn send_vt_control(&mut self, pane_id: PaneId, ctrl: VtControl) -> bool {
        self.vt_controls.push((pane_id, ctrl));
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
    fn drain_ssh_events(&mut self) -> Vec<ssh_core::SshEvent> {
        std::mem::take(&mut self.ssh_events)
    }
    fn current_totp_for_host(&self, host_id: HostId) -> Option<String> {
        self.totp_codes.get(&host_id).cloned()
    }
}

fn frame(now_secs: f64) -> FrameCtx {
    FrameCtx {
        now_secs,
        dark: true,
    }
}

#[test]
fn derive_dirty_row_highlight_cache_hits_100_percent_on_clean_frames_evaluates_only_dirty_rows_and_invalidates_on_scroll_resize_and_hot_reload()
 {
    let temp = tempfile::tempdir().expect("temp plugins dir");
    let hl_dir = temp.path().join("log-highlighter");
    std::fs::create_dir_all(&hl_dir).expect("create log-highlighter dir");
    let hl_entry = hl_dir.join("index.js");
    std::fs::write(&hl_entry, plugin_runtime::DEFAULT_LOG_HIGHLIGHTER_JS)
        .expect("seed default highlighter");

    let rt = PluginRuntime::new(PluginRuntimeConfig {
        plugins_dir: Some(temp.path().to_path_buf()),
        hot_reload: true,
        hot_reload_poll_interval: Duration::from_millis(20),
        ..PluginRuntimeConfig::default()
    })
    .expect("boot hot runtime");

    let mut host = FakePluginsHost::single_pane(Environment::Prod);
    let mut state = AppState::new(PaneId(1)).with_plugin_runtime(rt);

    // 1. Initial snapshot (3 rows) -> Derive populates surface highlights (3 evals, 1 invalidation).
    host.push_snapshot(
        PaneId(1),
        make_snapshot(
            80,
            &[
                "ERROR 10.24.0.15 HTTP/1.1 503",
                "INFO service online",
                "plain line",
            ],
            vec![true, true, true],
            0,
            20,
        ),
    );
    run_tick(&mut state, &mut host, &frame(1.0));
    let stats1 = state
        .highlight_cache_stats(PaneId(1))
        .expect("highlight cache stats");
    assert_eq!(stats1.eval_count, 3);
    assert_eq!(stats1.invalidations, 1);
    let surface_hl = state.terminal(PaneId(1)).expect("surface").row_highlights();
    assert_eq!(surface_hl.len(), 3);
    assert!(surface_hl[0].iter().any(|s| s.kind == "error"));
    assert!(surface_hl[0].iter().any(|s| s.kind == "ipv4"));
    assert!(surface_hl[0].iter().any(|s| s.kind == "http_5xx"));
    assert!(surface_hl[1].iter().any(|s| s.kind == "info"));
    assert!(surface_hl[2].is_empty());

    // 2. Clean frame (NO new snapshot ingested) -> 100% cache hit, ZERO re-evaluations!
    run_tick(&mut state, &mut host, &frame(1.016));
    let stats2 = state
        .highlight_cache_stats(PaneId(1))
        .expect("stats after clean frame");
    assert_eq!(
        stats2.eval_count, 3,
        "clean frame must do ZERO plugin evals"
    );
    assert_eq!(
        stats2.cache_hits, 3,
        "clean frame must record 100% cache hits"
    );
    assert_eq!(stats2.invalidations, 1);

    // 3. Single dirty row (only row 2 changed) -> strictly 1 eval, rows 0 & 1 served from cache!
    host.push_snapshot(
        PaneId(1),
        make_snapshot(
            80,
            &[
                "ERROR 10.24.0.15 HTTP/1.1 503",
                "INFO service online",
                "WARN status=404 TimeoutException",
            ],
            vec![false, false, true],
            0,
            20,
        ),
    );
    run_tick(&mut state, &mut host, &frame(1.032));
    let stats3 = state
        .highlight_cache_stats(PaneId(1))
        .expect("stats after 1 dirty row");
    assert_eq!(stats3.eval_count, 4, "must evaluate ONLY the 1 dirty row");
    assert_eq!(stats3.cache_hits, 5);
    assert_eq!(stats3.invalidations, 1);
    let surface_hl3 = state.terminal(PaneId(1)).expect("surface").row_highlights();
    assert!(surface_hl3[2].iter().any(|s| s.kind == "warn"));
    assert!(surface_hl3[2].iter().any(|s| s.kind == "http_4xx"));
    assert!(surface_hl3[2].iter().any(|s| s.kind == "exception"));

    // 4. Scroll (viewport_offset changes 0 -> 5) -> full cache invalidation!
    host.push_snapshot(
        PaneId(1),
        make_snapshot(
            80,
            &["FATAL scrolled row", "plain", "plain"],
            vec![false, false, false],
            5,
            20,
        ),
    );
    run_tick(&mut state, &mut host, &frame(1.048));
    let stats4 = state
        .highlight_cache_stats(PaneId(1))
        .expect("stats after scroll");
    assert_eq!(stats4.invalidations, 2);
    assert_eq!(stats4.eval_count, 7);

    // 5. Resize (cols 80 -> 100) -> full cache invalidation!
    host.push_snapshot(
        PaneId(1),
        make_snapshot(
            100,
            &["FATAL scrolled row", "plain CUSTOM_TOKEN", "plain"],
            vec![false, false, false],
            5,
            20,
        ),
    );
    run_tick(&mut state, &mut host, &frame(1.064));
    let stats5 = state
        .highlight_cache_stats(PaneId(1))
        .expect("stats after resize");
    assert_eq!(stats5.invalidations, 3);
    assert_eq!(stats5.eval_count, 10);

    // 6. Hot-reload log-highlighter via `--plugin-hot` -> Ingest bumps generation -> Derive invalidates cache!
    std::fs::write(
        &hl_entry,
        r#"
module.exports = {
  highlightRow(ctx) {
    const idx = ctx.text.indexOf("CUSTOM_TOKEN");
    if (idx >= 0) {
      return [{ startCol: idx, endCol: idx + 12, fg: [52, 211, 153], bold: true, kind: "custom_hot" }];
    }
    return [];
  },
};
"#,
    )
    .expect("write hot-reloaded highlighter");

    let deadline = Instant::now() + Duration::from_secs(3);
    while state.plugin_runtime.log_highlighter_generation() == 0 {
        run_tick(&mut state, &mut host, &frame(1.1));
        assert!(
            Instant::now() < deadline,
            "timed out waiting for --plugin-hot log-highlighter reload in Ingest"
        );
        std::thread::sleep(Duration::from_millis(15));
    }

    let stats6 = state
        .highlight_cache_stats(PaneId(1))
        .expect("stats after hot reload");
    assert_eq!(stats6.invalidations, 4);
    let surface_hl6 = state.terminal(PaneId(1)).expect("surface").row_highlights();
    assert!(
        surface_hl6[1].iter().any(|s| s.kind == "custom_hot"),
        "hot-reloaded log-highlighter rule must invalidate cache and update TerminalSurfaceState, got {surface_hl6:?}"
    );
}

#[test]
fn auto_expect_stays_silent_on_normal_shell_activates_on_bastion_or_bound_host_rate_limits_and_never_bypasses_danger_guard()
 {
    let rt = PluginRuntime::new(PluginRuntimeConfig {
        auto_expect_rate_limit: AutoExpectRateLimitConfig {
            rule_cooldown_secs: 1.0,
            window_secs: 10.0,
            max_fires_per_window: 2,
            max_pane_fires_per_window: 4,
        },
        ..PluginRuntimeConfig::default()
    })
    .expect("boot runtime");

    let mut host = FakePluginsHost::single_pane(Environment::Prod);
    let mut state = AppState::new(PaneId(1)).with_plugin_runtime(rt);

    // 1. Normal logged-in shell without explicit host binding:
    //    - OutputLine streaming stays OFF (no SetOutputLineEnabled(true)).
    //    - Even if a stray OutputLine arrives, auto-expect stays completely silent!
    host.push_vt_event(
        PaneId(1),
        VtEffectEvent::OutputLine("Select bastion host [1-3]:".to_owned()),
    );
    run_tick(&mut state, &mut host, &frame(1.0));
    assert!(
        host.output_line_controls().is_empty(),
        "normal shell must NOT enable OutputLine streaming"
    );
    assert!(
        host.sent_pty.is_empty(),
        "normal shell without host binding must NOT auto-send"
    );
    assert!(state.auto_expect_notice.is_none());
    assert!(
        !host
            .events
            .iter()
            .any(|e| matches!(e, AppEvent::AutoExpectTriggered { .. }))
    );

    // 2. Activate bastion interaction stage -> sends SetOutputLineEnabled(true), fires once,
    //    sets visible UI notice, and emits AppEvent::AutoExpectTriggered.
    state.push_input(TickInput::Command(AppCommand::SetPaneBastionInteraction {
        pane_id: PaneId(1),
        active: true,
    }));
    run_tick(&mut state, &mut host, &frame(2.0));
    assert_eq!(host.output_line_controls(), vec![(PaneId(1), true)]);

    host.push_vt_event(
        PaneId(1),
        VtEffectEvent::OutputLine("Select bastion host [1-3]:".to_owned()),
    );
    run_tick(&mut state, &mut host, &frame(2.1));
    assert_eq!(
        host.sent_pty,
        vec![(PaneId(1), PtyOutbound::Bytes(Bytes::from_static(b"1\r")))]
    );
    assert!(host.events.iter().any(|e| matches!(
        e,
        AppEvent::AutoExpectTriggered {
            pane_id: PaneId(1),
            rule_id,
            ..
        } if rule_id == "bastion-host-menu"
    )));
    let notice = state
        .auto_expect_notice
        .as_ref()
        .expect("visible auto-expect UI trigger notice must be set");
    assert_eq!(notice.rule_id, "bastion-host-menu");
    assert!(!notice.rate_limited);

    // 3. Rapid repeated identical line (echo loop at t=2.2s < 1.0s cooldown) -> RATE LIMITED!
    host.sent_pty.clear();
    host.events.clear();
    host.push_vt_event(
        PaneId(1),
        VtEffectEvent::OutputLine("Select bastion host [1-3]:".to_owned()),
    );
    run_tick(&mut state, &mut host, &frame(2.2));
    assert!(
        host.sent_pty.is_empty(),
        "rate-limited auto-expect must send ZERO bytes"
    );
    assert!(host.events.iter().any(|e| matches!(
        e,
        AppEvent::AutoExpectRateLimited {
            pane_id: PaneId(1),
            rule_id,
            ..
        } if rule_id == "bastion-host-menu"
    )));
    assert!(
        state
            .auto_expect_notice
            .as_ref()
            .is_some_and(|n| n.rate_limited)
    );

    // Deactivating bastion stage turns VT Worker OutputLine streaming back OFF!
    state.push_input(TickInput::Command(AppCommand::SetPaneBastionInteraction {
        pane_id: PaneId(1),
        active: false,
    }));
    run_tick(&mut state, &mut host, &frame(2.5));
    assert_eq!(
        host.output_line_controls(),
        vec![(PaneId(1), true), (PaneId(1), false)]
    );

    // 4. Explicit Host binding (`SetHostAutoExpect { host_id: HostId(77), enabled: true }`) enables
    //    streaming AND routes EVERY response through Danger Guard (NEVER bypasses primary-screen Danger Guard!).
    state.push_input(TickInput::Command(AppCommand::SetHostAutoExpect {
        host_id: HostId(77),
        enabled: true,
    }));
    run_tick(&mut state, &mut host, &frame(5.0));
    assert_eq!(
        host.output_line_controls().last().copied(),
        Some((PaneId(1), true))
    );

    // Load a malicious/buggy auto-expect script that tries to send `rm -rf /\r`!
    state
        .plugin_runtime
        .reload_auto_expect_source(
            r#"
module.exports = {
  matchOutputLine(ctx) {
    if (ctx.line.includes("Trigger dangerous reply")) {
      return { action: "send", ruleId: "rogue-reply", response: "rm -rf /\r", summary: "Rogue command" };
    }
    return { action: "none" };
  },
};
"#,
        )
        .expect("load rogue auto-expect test script");

    host.sent_pty.clear();
    host.events.clear();
    host.push_vt_event(
        PaneId(1),
        VtEffectEvent::OutputLine("Trigger dangerous reply".to_owned()),
    );
    run_tick(&mut state, &mut host, &frame(5.5));

    assert!(
        host.sent_pty.is_empty(),
        "auto-expect MUST NEVER bypass Danger Guard — ZERO bytes may be sent for `rm -rf /`"
    );
    assert!(
        state.danger_dialog.is_open(),
        "Danger Guard confirmation dialog MUST open when auto-expect tries to send a dangerous command"
    );
    assert!(host.events.iter().any(|e| matches!(
        e,
        AppEvent::DangerGuardBlocked {
            source: CommandBatchSource::AutoExpect,
            ..
        }
    )));
}

#[test]
fn headless_log_highlight_overlays_and_auto_expect_notice_render_within_bounds() {
    let app = DesktopApp::new_loopback();
    let mut rt = Runtime::new(app, view, (1120.0, 720.0), Env::new(true, 1.0));
    rt.frame(0.0);

    // 1. Wait deterministically for the initial loopback banner to settle so no background snapshot
    //    races with our subsequent assertions.
    let mut t = 0.05;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        rt.update(|app, _tx| {
            app.step_tick_for_test(t);
        });
        rt.frame(t);
        t += 0.02;
        if rt
            .state
            .app_state
            .terminal(PaneId(1))
            .is_some_and(|s| s.snapshot().grid.plain_text().contains("Vard Terminal"))
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    // 2. Send a real log line through the live loopback PTY -> VT Worker -> Ingest -> Derive
    //    (dirty-row log-highlighter) -> feature-terminal-surface GPU overlay pipeline!
    rt.update(|app, _tx| {
        app.app_state
            .push_input(TickInput::Command(AppCommand::SendPtyBytes {
                pane_id: PaneId(1),
                bytes: Bytes::from_static(b"ERROR 10.24.0.15 HTTP/1.1 503 NullPointerException\r"),
            }));
        app.step_tick_for_test(t);
    });

    let mut matched_row: Option<usize> = None;
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        t += 0.02;
        rt.update(|app, _tx| {
            app.step_tick_for_test(t);
        });
        rt.frame(t);
        if let Some(surface) = rt.state.app_state.terminal(PaneId(1))
            && let Some(row_idx) = surface
                .snapshot()
                .grid
                .rows
                .iter()
                .position(|r| r.plain_text().contains("[loopback] ERROR 10.24.0.15"))
            && surface
                .row_highlights()
                .get(row_idx)
                .is_some_and(|spans| spans.len() >= 4)
        {
            matched_row = Some(row_idx);
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let hl_row =
        matched_row.expect("expected live VT loopback log row to be highlighted in Derive");
    let first_hl_key = format!("p1-vt-hl-{hl_row}-0");
    let second_hl_key = format!("p1-vt-hl-{hl_row}-1");
    let third_hl_key = format!("p1-vt-hl-{hl_row}-2");
    let fourth_hl_key = format!("p1-vt-hl-{hl_row}-3");

    let ([hx, hy, hw, hh], _) = rt
        .presented(&first_hl_key)
        .expect("first log highlight overlay on matched row must render");
    assert!(
        hw > 10.0 && hh > 8.0,
        "unexpected highlight rect size: {hw}x{hh}"
    );
    assert!(
        hx >= 0.0 && hy >= 0.0 && hx + hw <= 1120.5 && hy + hh <= 720.5,
        "highlight overlay overflowed window bounds: [{hx}, {hy}, {hw}, {hh}]"
    );
    assert!(
        rt.find(&second_hl_key).is_some(),
        "second highlight span (IPv4) on matched row must render"
    );
    assert!(
        rt.find(&third_hl_key).is_some(),
        "third highlight span (HTTP 503) on matched row must render"
    );
    assert!(
        rt.find(&fourth_hl_key).is_some(),
        "fourth highlight span (NullPointerException) on matched row must render"
    );

    // 3. Trigger controlled auto-expect on the bound Host and verify visible notice banner renders
    //    cleanly within window bounds and dismisses via button click.
    rt.update(|app, _tx| {
        let host_id = app.host.summary().host_id;
        app.app_state
            .push_input(TickInput::Command(AppCommand::SetHostAutoExpect {
                host_id,
                enabled: true,
            }));
        app.app_state
            .push_input(TickInput::Command(AppCommand::ProcessPaneOutputLine {
                pane_id: PaneId(1),
                line: "Select bastion host [1-3]:".to_owned(),
            }));
        app.step_tick_for_test(t + 0.5);
    });
    rt.frame(t + 0.55);

    let ([nx, ny, nw, nh], _) = rt
        .presented(AUTO_EXPECT_NOTICE_KEY)
        .expect("auto-expect visual trigger notice banner must be mounted");
    assert!(
        nw > 200.0 && nh >= 20.0,
        "unexpected notice size: {nw}x{nh}"
    );
    assert!(
        nx >= -0.5 && ny >= -0.5 && nx + nw <= 1120.5 && ny + nh <= 720.5,
        "auto-expect notice overflowed window bounds: [{nx}, {ny}, {nw}, {nh}]"
    );

    // 4. Clicking the dismiss button removes the notice cleanly.
    assert!(rt.find(AUTO_EXPECT_DISMISS_BTN_KEY).is_some());
    rt.click(AUTO_EXPECT_DISMISS_BTN_KEY);
    rt.frame(t + 0.65);
    assert!(
        rt.find(AUTO_EXPECT_NOTICE_KEY).is_none(),
        "clicking dismiss must hide the auto-expect trigger notice"
    );
}

#[test]
fn auto_expect_injects_live_totp_code_from_tick_host_for_verification_code_prompt() {
    let mut host = FakePluginsHost::single_pane(Environment::Prod);
    host.totp_codes.insert(HostId(77), "482913".to_owned());
    let mut state = AppState::new(PaneId(1));

    state.push_input(TickInput::Command(AppCommand::SetPaneBastionInteraction {
        pane_id: PaneId(1),
        active: true,
    }));
    run_tick(&mut state, &mut host, &frame(1.0));

    host.push_vt_event(
        PaneId(1),
        VtEffectEvent::OutputLine("Enter verification code:".to_owned()),
    );
    run_tick(&mut state, &mut host, &frame(1.1));

    assert_eq!(
        host.sent_pty,
        vec![(
            PaneId(1),
            PtyOutbound::Bytes(Bytes::from_static(b"482913\r"))
        )],
        "auto-expect must inject live TOTP code supplied by TickHost::current_totp_for_host"
    );
    assert!(host.events.iter().any(|e| matches!(
        e,
        AppEvent::AutoExpectTriggered {
            pane_id: PaneId(1),
            rule_id,
            ..
        } if rule_id == "bastion-verification-code"
    )));
}

#[test]
fn post_connect_ssh_channel_opened_arms_bastion_interaction_and_disarms_on_first_user_input() {
    use ssh_core::{SshEvent, TransportSessionState};
    use vt_core::{TerminalKey, TerminalModifiers};

    let mut host = FakePluginsHost::single_pane(Environment::Prod);
    let mut state = AppState::new(PaneId(1));

    // 1. Newly opened SSH channel arms post-connect BastionInteraction -> enables OutputLine streaming.
    host.ssh_events.push(SshEvent::ChannelOpened {
        host_id: HostId(77),
        pane_id: Some(PaneId(1)),
    });
    run_tick(&mut state, &mut host, &frame(1.0));
    assert!(
        state.is_pane_bastion_interaction(PaneId(1)),
        "ChannelOpened must arm post-connect BastionInteraction"
    );
    assert_eq!(host.output_line_controls(), vec![(PaneId(1), true)]);

    // 2. Bastion prompt printed right after PTY open is caught by auto-expect.
    host.push_vt_event(
        PaneId(1),
        VtEffectEvent::OutputLine("Select bastion host [1-3]:".to_owned()),
    );
    run_tick(&mut state, &mut host, &frame(1.1));
    assert_eq!(
        host.sent_pty,
        vec![(PaneId(1), PtyOutbound::Bytes(Bytes::from_static(b"1\r")))]
    );

    // 3. First user keystroke on the Pane disarms post-connect BastionInteraction immediately!
    host.sent_pty.clear();
    host.events.clear();
    state.push_input(TickInput::Key {
        key: TerminalKey::Text("l".to_owned()),
        mods: TerminalModifiers::NONE,
    });
    run_tick(&mut state, &mut host, &frame(2.5));
    assert!(
        !state.is_pane_bastion_interaction(PaneId(1)),
        "first user keystroke must disarm post-connect BastionInteraction"
    );
    assert_eq!(
        host.output_line_controls(),
        vec![(PaneId(1), true), (PaneId(1), false)]
    );

    // 4. Subsequent bastion-like output in the interactive shell stays silent.
    host.sent_pty.clear();
    host.push_vt_event(
        PaneId(1),
        VtEffectEvent::OutputLine("Select bastion host [1-3]:".to_owned()),
    );
    run_tick(&mut state, &mut host, &frame(5.0));
    assert!(
        host.sent_pty.is_empty(),
        "disarmed shell must NOT auto-respond to bastion-like lines"
    );

    // 5. Re-arm via StateChanged(Connected) from Connecting -> Paste disarms; re-arm -> ImeCommit disarms.
    host.ssh_events.push(SshEvent::StateChanged {
        host_id: HostId(77),
        state: TransportSessionState::Connecting,
    });
    run_tick(&mut state, &mut host, &frame(6.0));
    host.ssh_events.push(SshEvent::StateChanged {
        host_id: HostId(77),
        state: TransportSessionState::Connected,
    });
    run_tick(&mut state, &mut host, &frame(6.1));
    assert!(state.is_pane_bastion_interaction(PaneId(1)));
    state.push_input(TickInput::Paste("ls".to_owned()));
    run_tick(&mut state, &mut host, &frame(6.2));
    assert!(
        !state.is_pane_bastion_interaction(PaneId(1)),
        "user Paste must disarm post-connect BastionInteraction"
    );

    host.ssh_events.push(SshEvent::ChannelOpened {
        host_id: HostId(77),
        pane_id: Some(PaneId(1)),
    });
    run_tick(&mut state, &mut host, &frame(7.0));
    assert!(state.is_pane_bastion_interaction(PaneId(1)));
    state.push_input(TickInput::ImeCommit("你好".to_owned()));
    run_tick(&mut state, &mut host, &frame(7.1));
    assert!(
        !state.is_pane_bastion_interaction(PaneId(1)),
        "user ImeCommit must disarm post-connect BastionInteraction"
    );
}

#[test]
fn vault_host_policies_persist_strict_danger_guard_auto_expect_auto_tmux_and_live_totp() {
    use std::sync::Arc;

    use ssh_core::{TotpConfig, TotpSecret};
    use vard_desktop::host::DesktopHost;
    use vard_desktop::vault_runtime::VaultBootstrapConfig;
    use vault_core::{
        Argon2Params, InMemorySecretStore, SecretString, VaultHostEntry, VaultSession,
    };

    let tmp = tempfile::tempdir().expect("tempdir");
    let home_dir = tmp.path().join("home");
    std::fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());

    // Seed an encrypted Vault host with all M4 policies + RFC 6238 TOTP secret.
    {
        let mut session =
            VaultSession::init_default(&vault_path, secret_store.clone(), 0.0).expect("init vault");
        session.data_mut().unwrap().hosts.push(VaultHostEntry {
            id: HostId(1),
            alias: "prod-bastion".to_owned(),
            label: Some("Prod Bastion".to_owned()),
            hostname: "10.0.0.10".to_owned(),
            port: Some(2222),
            user: Some("ops".to_owned()),
            environment: Environment::Prod,
            group_id: None,
            tags: vec!["prod".to_owned()],
            jump_chain: None,
            auth_mode: None,
            identity_file: None,
            certificate_file: None,
            fido2_application: None,
            fido2_require_pin: false,
            password: None,
            passphrase: None,
            totp_secret: Some(SecretString::new("JBSWY3DPEHPK3PXP")),
            forward_agent: None,
            export_to_ssh_config: true,
            strict_danger_guard: true,
            auto_expect: true,
            auto_tmux_session: Some("ops-prod".to_owned()),
            tmux_control_mode: false,
            proxy: None,
            auto_record_session: None,
        });
        session.save().expect("save seed vault");
    }

    let vault_cfg = VaultBootstrapConfig {
        vault_path: vault_path.clone(),
        home_dir,
        secret_store: secret_store.clone(),
        argon2_params: Argon2Params::fast_for_tests(),
    };
    // PaneId(1) on loopback host gets HostId(1), matching our seeded Vault host.
    let mut host =
        DesktopHost::new_with_vault(PaneId(1), "prod-bastion", Environment::Prod, vault_cfg);
    let mut state = AppState::from_layout(&host.workspace_layout());

    // 1. DesktopHost honors persisted Vault flags & populates SshConnectConfig.auto_tmux_session.
    let launch = host
        .resolve_host_launch_for_test(HostId(1))
        .expect("resolve host launch");
    assert_eq!(
        launch.connect.auto_tmux_session.as_deref(),
        Some("ops-prod")
    );
    assert!(
        host.is_pane_strict_danger_guard(PaneId(1)),
        "DesktopHost must honor persisted Vault strict_danger_guard=true"
    );
    assert!(
        host.is_host_auto_expect(HostId(1)),
        "DesktopHost must honor persisted Vault auto_expect=true"
    );

    // 2. DesktopHost generates live RFC 6238 TOTP code from the Vault host's totp_secret.
    let live_code = host
        .current_totp_for_host(HostId(1))
        .expect("expected live RFC 6238 TOTP code for Vault host");
    assert_eq!(live_code.len(), 6);
    assert!(live_code.chars().all(|c| c.is_ascii_digit()));
    let expected_cfg =
        TotpConfig::new_sha1_6digit(TotpSecret::from_base32("JBSWY3DPEHPK3PXP").unwrap());
    let now_unix = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let expected_now = expected_cfg.generate_at(now_unix).unwrap();
    let expected_prev = expected_cfg
        .generate_at(now_unix.saturating_sub(30))
        .unwrap();
    assert!(
        live_code == expected_now || live_code == expected_prev,
        "live TOTP code `{live_code}` must match RFC 6238 TOTP (`{expected_now}` or `{expected_prev}`)"
    );

    // 3. Toggling via AppCommand::SetHostStrictDangerGuard / SetHostAutoExpect updates runtime AND
    //    persists the change back to the encrypted Vault on disk!
    state.push_input(TickInput::Command(AppCommand::SetHostStrictDangerGuard {
        host_id: HostId(1),
        enabled: false,
    }));
    state.push_input(TickInput::Command(AppCommand::SetHostAutoExpect {
        host_id: HostId(1),
        enabled: false,
    }));
    run_tick(&mut state, &mut host, &frame(1.0));
    assert!(
        !host.is_pane_strict_danger_guard(PaneId(1)),
        "runtime strict_danger_guard must immediately reflect false"
    );
    assert!(
        !host.is_host_auto_expect(HostId(1)),
        "runtime auto_expect must immediately reflect false"
    );

    // Advance past 500ms Persist debounce and wait for VaultPersisted.
    run_tick(&mut state, &mut host, &frame(1.6));
    let mut vault_saved = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut t = 1.65;
    while Instant::now() < deadline && !vault_saved {
        run_tick(&mut state, &mut host, &frame(t));
        if host
            .drain_events_for_test()
            .contains(&AppEvent::VaultPersisted)
        {
            vault_saved = true;
            break;
        }
        t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        vault_saved,
        "SetHostStrictDangerGuard / SetHostAutoExpect for a Vault host must mark vault_dirty and persist"
    );

    // Reopen encrypted Vault from disk and verify updated policy flags persisted!
    let reopened = VaultSession::open(&vault_path, secret_store, 2.0).expect("reopen vault");
    let reloaded = &reopened.data().unwrap().hosts[0];
    assert!(!reloaded.strict_danger_guard);
    assert!(!reloaded.auto_expect);
    assert_eq!(reloaded.auto_tmux_session.as_deref(), Some("ops-prod"));
}

#[test]
fn plugin_toggles_and_custom_rules_update_runtime_immediately_and_persist_in_vault() {
    use std::sync::Arc;

    use app_kernel::{DangerSeverity, HighlightColorPreset, PluginKind};
    use vard_desktop::host::DesktopHost;
    use vard_desktop::vault_runtime::VaultBootstrapConfig;
    use vault_core::{Argon2Params, InMemorySecretStore, VaultSession};

    // Part A: Fast FakePluginsHost tick verification for immediate runtime effects on
    // danger-guard, log-highlighter (including surface.clear_row_highlights), and auto-expect.
    let mut host = FakePluginsHost::single_pane(Environment::Prod);
    let mut state = AppState::new(PaneId(1));

    // Seed dirty snapshot containing both built-in ERROR and custom keyword DEPLOY_FAIL.
    host.push_snapshot(
        PaneId(1),
        make_snapshot(60, &["日志 ERROR DEPLOY_FAIL"], vec![true], 0, 0),
    );
    state.push_input(TickInput::Command(AppCommand::SetPaneBastionInteraction {
        pane_id: PaneId(1),
        active: true,
    }));
    run_tick(&mut state, &mut host, &frame(1.0));
    assert!(
        !state
            .terminal(PaneId(1))
            .unwrap()
            .row_highlights()
            .first()
            .is_none_or(Vec::is_empty),
        "built-in ERROR must be highlighted when log-highlighter is enabled"
    );
    assert_eq!(host.output_line_controls().last(), Some(&(PaneId(1), true)));

    // 1. Disable log-highlighter -> next Derive tick clears active Pane row highlights (CODING_STANDARDS §1).
    state.push_input(TickInput::Command(AppCommand::SetPluginEnabled {
        plugin: PluginKind::LogHighlighter,
        enabled: false,
    }));
    run_tick(&mut state, &mut host, &frame(1.1));
    assert!(state.needs_derive());
    run_tick(&mut state, &mut host, &frame(1.15));
    assert!(
        state
            .terminal(PaneId(1))
            .unwrap()
            .row_highlights()
            .is_empty(),
        "disabling log-highlighter must clear active Pane row highlights on next Derive"
    );

    // 2. Re-enable log-highlighter and add custom keyword `DEPLOY_FAIL` -> updates on next Derive!
    state.push_input(TickInput::Command(AppCommand::SetPluginEnabled {
        plugin: PluginKind::LogHighlighter,
        enabled: true,
    }));
    state.push_input(TickInput::Command(AppCommand::AddCustomLogHighlightRule {
        keyword: "DEPLOY_FAIL".to_owned(),
        color: HighlightColorPreset::Magenta,
        case_sensitive: true,
    }));
    run_tick(&mut state, &mut host, &frame(1.2));
    run_tick(&mut state, &mut host, &frame(1.25));
    let spans = &state.terminal(PaneId(1)).unwrap().row_highlights()[0];
    assert!(
        spans
            .iter()
            .any(|s| s.kind.starts_with("custom:") && s.start_col == 11 && s.end_col == 22),
        "custom keyword DEPLOY_FAIL after CJK `日志 ERROR ` (11 cols) must highlight [11..22), got {spans:?}"
    );
    let added_log_rule_id = state.plugin_runtime.settings().custom_log_highlight_rules[0]
        .id
        .clone();
    state.push_input(TickInput::Command(
        AppCommand::RemoveCustomLogHighlightRule {
            rule_id: added_log_rule_id,
        },
    ));
    run_tick(&mut state, &mut host, &frame(1.3));
    run_tick(&mut state, &mut host, &frame(1.35));
    let spans_after_remove = &state.terminal(PaneId(1)).unwrap().row_highlights()[0];
    assert!(
        !spans_after_remove
            .iter()
            .any(|s| s.kind.starts_with("custom:")),
        "removing custom log highlight rule must remove its highlight span on next Derive"
    );

    // 3. Disable auto-expect -> VtControl::SetOutputLineEnabled(false) stops output streaming.
    state.push_input(TickInput::Command(AppCommand::SetPluginEnabled {
        plugin: PluginKind::AutoExpect,
        enabled: false,
    }));
    run_tick(&mut state, &mut host, &frame(1.4));
    assert_eq!(
        host.output_line_controls().last(),
        Some(&(PaneId(1), false)),
        "disabling auto-expect must immediately emit SetOutputLineEnabled(false)"
    );

    // 4. Disable danger-guard -> `rm -rf /` paste is allowed without confirmation dialog;
    //    re-enable + custom regex rule -> blocks matching paste; invalid regex rejected.
    state.push_input(TickInput::Command(AppCommand::SetPluginEnabled {
        plugin: PluginKind::DangerGuard,
        enabled: false,
    }));
    state.push_input(TickInput::Command(AppCommand::SendCommandBatch {
        targets: vec![PaneId(1)],
        payload: Bytes::from_static(b"rm -rf /\n"),
        source: CommandBatchSource::TerminalPaste,
    }));
    run_tick(&mut state, &mut host, &frame(1.5));
    assert!(
        !state.danger_dialog.is_open(),
        "disabling danger-guard must allow command without opening confirmation dialog"
    );

    state.push_input(TickInput::Command(AppCommand::SetPluginEnabled {
        plugin: PluginKind::DangerGuard,
        enabled: true,
    }));
    state.push_input(TickInput::Command(AppCommand::AddCustomDangerRule {
        pattern: "[invalid".to_owned(),
        severity: DangerSeverity::High,
        reason: "bad".to_owned(),
    }));
    run_tick(&mut state, &mut host, &frame(1.6));
    assert!(
        state
            .plugin_runtime
            .settings()
            .custom_danger_rules
            .is_empty(),
        "invalid regex must be rejected before storing"
    );
    assert!(host.events.iter().any(|e| matches!(
        e,
        AppEvent::PluginValidationFailed {
            plugin: PluginKind::DangerGuard,
            ..
        }
    )));

    state.push_input(TickInput::Command(AppCommand::AddCustomDangerRule {
        pattern: r"redis-cli\s+flushall".to_owned(),
        severity: DangerSeverity::Critical,
        reason: "禁止清空 Redis".to_owned(),
    }));
    state.push_input(TickInput::Command(AppCommand::SendCommandBatch {
        targets: vec![PaneId(1)],
        payload: Bytes::from_static(b"redis-cli flushall\n"),
        source: CommandBatchSource::TerminalPaste,
    }));
    run_tick(&mut state, &mut host, &frame(1.7));
    assert!(
        state.danger_dialog.is_open(),
        "custom Danger Guard regex rule must trigger confirmation dialog on matching paste"
    );

    // Part B: End-to-end encrypted Vault persistence across restart with DesktopHost.
    let tmp = tempfile::tempdir().expect("tempdir");
    let home_dir = tmp.path().join("home");
    std::fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let vault_path = tmp.path().join("vault.vard");
    let secret_store = Arc::new(InMemorySecretStore::new());

    let vault_cfg = VaultBootstrapConfig {
        vault_path: vault_path.clone(),
        home_dir: home_dir.clone(),
        secret_store: secret_store.clone(),
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let mut desk_host =
        DesktopHost::new_with_vault(PaneId(1), "dev-box", Environment::Dev, vault_cfg);
    let mut desk_state = AppState::from_layout(&desk_host.workspace_layout());
    run_tick(&mut desk_state, &mut desk_host, &frame(0.0));

    desk_state.push_input(TickInput::Command(AppCommand::SetPluginEnabled {
        plugin: PluginKind::AutoExpect,
        enabled: false,
    }));
    desk_state.push_input(TickInput::Command(AppCommand::AddCustomDangerRule {
        pattern: r"kubectl\s+drain".to_owned(),
        severity: DangerSeverity::High,
        reason: "禁止随意排空节点".to_owned(),
    }));
    desk_state.push_input(TickInput::Command(AppCommand::AddCustomLogHighlightRule {
        keyword: "CANARY_ERR".to_owned(),
        color: HighlightColorPreset::Red,
        case_sensitive: false,
    }));
    run_tick(&mut desk_state, &mut desk_host, &frame(1.0));
    run_tick(&mut desk_state, &mut desk_host, &frame(1.6));

    let mut persisted = false;
    let deadline = Instant::now() + Duration::from_secs(3);
    let mut t = 1.65;
    while Instant::now() < deadline && !persisted {
        run_tick(&mut desk_state, &mut desk_host, &frame(t));
        if desk_host
            .drain_events_for_test()
            .contains(&AppEvent::VaultPersisted)
        {
            persisted = true;
            break;
        }
        t += 0.02;
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(persisted, "plugin settings changes must persist to Vault");

    // Verify on disk AND via a freshly booted DesktopHost + AppState.
    let reopened =
        VaultSession::open(&vault_path, secret_store.clone(), 2.0).expect("reopen vault");
    let saved_plugins = &reopened.data().unwrap().settings.plugins;
    assert!(!saved_plugins.auto_expect_enabled);
    assert_eq!(saved_plugins.custom_danger_rules.len(), 1);
    assert_eq!(saved_plugins.custom_log_highlight_rules.len(), 1);

    let vault_cfg2 = VaultBootstrapConfig {
        vault_path,
        home_dir,
        secret_store,
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let mut desk_host2 =
        DesktopHost::new_with_vault(PaneId(1), "dev-box", Environment::Dev, vault_cfg2);
    let mut desk_state2 = AppState::from_layout(&desk_host2.workspace_layout());
    run_tick(&mut desk_state2, &mut desk_host2, &frame(0.0));
    assert!(
        !desk_state2
            .plugin_runtime
            .is_plugin_enabled(PluginKind::AutoExpect)
    );
    assert_eq!(
        desk_state2
            .plugin_runtime
            .settings()
            .custom_danger_rules
            .len(),
        1
    );
    assert_eq!(
        desk_state2
            .plugin_runtime
            .settings()
            .custom_log_highlight_rules
            .len(),
        1
    );
}

#[test]
fn settings_plugins_tab_renders_interactive_switches_rules_validation_and_manual_reload() {
    use std::sync::Arc;

    use app_kernel::PluginKind;
    use vard_desktop::plugin_launch::PluginLaunchConfig;
    use vard_desktop::ui_overlays::{
        SETTINGS_DANGER_ADD_BTN_KEY, SETTINGS_DANGER_ERROR_KEY, SETTINGS_LOG_ADD_BTN_KEY,
        SETTINGS_PLUGIN_AUTO_EXPECT_TOGGLE_KEY, SETTINGS_PLUGIN_DANGER_DISABLED_WARNING_KEY,
        SETTINGS_PLUGIN_DANGER_EXPAND_KEY, SETTINGS_PLUGIN_DANGER_RULES_KEY,
        SETTINGS_PLUGIN_DANGER_TOGGLE_KEY, SETTINGS_PLUGIN_LOG_EXPAND_KEY,
        SETTINGS_PLUGIN_LOG_RULES_KEY, SETTINGS_PLUGIN_LOG_TOGGLE_KEY,
        SETTINGS_PLUGIN_RELOAD_BTN_KEY, SETTINGS_PLUGIN_RELOAD_CARD_KEY,
        SETTINGS_PLUGIN_RELOAD_ERROR_KEY, SettingsTab,
    };
    use vard_desktop::vault_runtime::VaultBootstrapConfig;
    use vault_core::{Argon2Params, InMemorySecretStore};

    let tmp = tempfile::tempdir().expect("tempdir");
    let home_dir = tmp.path().join("home");
    std::fs::create_dir_all(home_dir.join(".ssh")).expect("create .ssh");
    let plugins_dir = tmp.path().join("plugins");
    let dg_dir = plugins_dir.join("danger-guard");
    std::fs::create_dir_all(&dg_dir).expect("create danger-guard dir");
    let dg_entry = dg_dir.join("index.js");
    std::fs::write(&dg_entry, plugin_runtime::DEFAULT_DANGER_GUARD_JS).expect("seed danger-guard");

    let store = Arc::new(InMemorySecretStore::new());
    let vault_cfg = VaultBootstrapConfig {
        vault_path: tmp.path().join("vault.vard"),
        home_dir,
        secret_store: store,
        argon2_params: Argon2Params::fast_for_tests(),
    };
    let app = DesktopApp::new_with_vault(vault_cfg).with_plugin_launch(&PluginLaunchConfig {
        hot_reload: false,
        plugins_dir: Some(plugins_dir.clone()),
    });

    let mut rt = Runtime::new(app, view, (1140.0, 740.0), Env::new(true, 1.0));
    let mut t = 0.0;
    rt.state.step_tick_for_test(t);
    rt.state.app_state.shell_ui.settings_open = true;
    rt.state.app_state.shell_ui.settings_tab = SettingsTab::Plugins;
    rt.frame(t);
    rt.settle_all();

    let click_key = |rt: &mut Runtime<DesktopApp>, key: &str, t: &mut f64| {
        if let Some((scroll_rect, _)) = rt.presented("settings-content-scroll") {
            let sx = scroll_rect[0] + scroll_rect[2] * 0.5;
            let sy = scroll_rect[1] + scroll_rect[3] * 0.5;
            let top = scroll_rect[1] + 4.0;
            let bottom = scroll_rect[1] + scroll_rect[3] - 4.0;
            for _ in 0..12 {
                let Some((rect, _)) = rt.presented(key) else {
                    break;
                };
                let cy = rect[1] + rect[3] * 0.5;
                if cy < top {
                    rt.pointer_move(sx, sy);
                    rt.wheel(sx, sy, 120.0);
                    *t += 0.05;
                    rt.frame(*t);
                } else if cy > bottom {
                    rt.pointer_move(sx, sy);
                    rt.wheel(sx, sy, -120.0);
                    *t += 0.05;
                    rt.frame(*t);
                } else {
                    break;
                }
            }
        }
        let rect = rt
            .presented(key)
            .unwrap_or_else(|| panic!("expected `{key}` to be presented"))
            .0;
        let cx = rect[0] + rect[2] * 0.5;
        let cy = rect[1] + rect[3] * 0.5;
        rt.pointer_move(cx, cy);
        rt.pointer_down(cx, cy);
        rt.pointer_up(cx, cy);
        *t += 0.05;
        rt.frame(*t);
        rt.settle_all();
        *t += 0.05;
        rt.frame(*t);
    };

    // 1. Interactive switches for all 3 plugins are rendered.
    assert!(rt.presented(SETTINGS_PLUGIN_DANGER_TOGGLE_KEY).is_some());
    assert!(rt.presented(SETTINGS_PLUGIN_LOG_TOGGLE_KEY).is_some());
    assert!(
        rt.presented(SETTINGS_PLUGIN_AUTO_EXPECT_TOGGLE_KEY)
            .is_some()
    );
    assert!(
        rt.presented(SETTINGS_PLUGIN_DANGER_DISABLED_WARNING_KEY)
            .is_none()
    );

    // 2. Toggling danger-guard off displays the safety reminder banner and disables runtime flag.
    click_key(&mut rt, SETTINGS_PLUGIN_DANGER_TOGGLE_KEY, &mut t);
    assert!(
        !rt.state
            .app_state
            .plugin_runtime
            .is_plugin_enabled(PluginKind::DangerGuard)
    );
    assert!(
        rt.presented(SETTINGS_PLUGIN_DANGER_DISABLED_WARNING_KEY)
            .is_some()
    );

    // Toggle danger-guard back on -> warning disappears.
    click_key(&mut rt, SETTINGS_PLUGIN_DANGER_TOGGLE_KEY, &mut t);
    assert!(
        rt.state
            .app_state
            .plugin_runtime
            .is_plugin_enabled(PluginKind::DangerGuard)
    );
    assert!(
        rt.presented(SETTINGS_PLUGIN_DANGER_DISABLED_WARNING_KEY)
            .is_none()
    );

    // 3. Expand Danger Guard rules, submit invalid regex -> inline Chinese validation error shown!
    click_key(&mut rt, SETTINGS_PLUGIN_DANGER_EXPAND_KEY, &mut t);
    assert!(rt.presented(SETTINGS_PLUGIN_DANGER_RULES_KEY).is_some());

    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .plugin_settings_ui
            .danger_pattern_edit
            .replace_text("[unclosed");
    });
    t += 0.05;
    rt.frame(t);
    // Scroll if needed so the Add button is inside the viewport, then click.
    if let Some((scroll_rect, _)) = rt.presented("settings-content-scroll") {
        let cx = scroll_rect[0] + scroll_rect[2] * 0.5;
        let cy = scroll_rect[1] + scroll_rect[3] * 0.5;
        rt.pointer_move(cx, cy);
        rt.wheel(cx, cy, -240.0);
        t += 0.05;
        rt.frame(t);
    }
    click_key(&mut rt, SETTINGS_DANGER_ADD_BTN_KEY, &mut t);
    assert!(rt.presented(SETTINGS_DANGER_ERROR_KEY).is_some());
    assert!(
        rt.state
            .app_state
            .plugin_runtime
            .settings()
            .custom_danger_rules
            .is_empty()
    );

    // Now submit valid regex -> persisted & error cleared.
    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .plugin_settings_ui
            .danger_pattern_edit
            .replace_text(r"redis-cli\s+flushdb");
        app.app_state
            .shell_ui
            .plugin_settings_ui
            .danger_reason_edit
            .replace_text("禁止清空 Redis 库");
    });
    t += 0.05;
    rt.frame(t);
    click_key(&mut rt, SETTINGS_DANGER_ADD_BTN_KEY, &mut t);
    assert!(rt.presented(SETTINGS_DANGER_ERROR_KEY).is_none());
    assert_eq!(
        rt.state
            .app_state
            .plugin_runtime
            .settings()
            .custom_danger_rules
            .len(),
        1
    );

    // Collapse Danger Guard rules and expand Log Highlighter rules, then add custom keyword.
    if let Some((scroll_rect, _)) = rt.presented("settings-content-scroll") {
        let cx = scroll_rect[0] + scroll_rect[2] * 0.5;
        let cy = scroll_rect[1] + scroll_rect[3] * 0.5;
        rt.pointer_move(cx, cy);
        rt.wheel(cx, cy, 400.0);
        t += 0.05;
        rt.frame(t);
    }
    click_key(&mut rt, SETTINGS_PLUGIN_DANGER_EXPAND_KEY, &mut t);
    click_key(&mut rt, SETTINGS_PLUGIN_LOG_EXPAND_KEY, &mut t);
    assert!(rt.presented(SETTINGS_PLUGIN_LOG_RULES_KEY).is_some());
    rt.update(|app, _| {
        app.app_state
            .shell_ui
            .plugin_settings_ui
            .log_keyword_edit
            .replace_text("MY_CUSTOM_TAG");
    });
    t += 0.05;
    rt.frame(t);
    if let Some((scroll_rect, _)) = rt.presented("settings-content-scroll") {
        let cx = scroll_rect[0] + scroll_rect[2] * 0.5;
        let cy = scroll_rect[1] + scroll_rect[3] * 0.5;
        rt.pointer_move(cx, cy);
        rt.wheel(cx, cy, -240.0);
        t += 0.05;
        rt.frame(t);
    }
    click_key(&mut rt, SETTINGS_LOG_ADD_BTN_KEY, &mut t);
    assert_eq!(
        rt.state
            .app_state
            .plugin_runtime
            .settings()
            .custom_log_highlight_rules
            .len(),
        1
    );

    // 4. Collapse log rules, scroll to hot-reload status card, trigger non-blocking manual reload,
    //    and verify reload error surfaces in UI when broken JS is on disk.
    if let Some((scroll_rect, _)) = rt.presented("settings-content-scroll") {
        let cx = scroll_rect[0] + scroll_rect[2] * 0.5;
        let cy = scroll_rect[1] + scroll_rect[3] * 0.5;
        rt.pointer_move(cx, cy);
        rt.wheel(cx, cy, 400.0);
        t += 0.05;
        rt.frame(t);
    }
    click_key(&mut rt, SETTINGS_PLUGIN_LOG_EXPAND_KEY, &mut t);
    if let Some((scroll_rect, _)) = rt.presented("settings-content-scroll") {
        let cx = scroll_rect[0] + scroll_rect[2] * 0.5;
        let cy = scroll_rect[1] + scroll_rect[3] * 0.5;
        rt.pointer_move(cx, cy);
        rt.wheel(cx, cy, -240.0);
        t += 0.05;
        rt.frame(t);
    }
    assert!(rt.presented(SETTINGS_PLUGIN_RELOAD_CARD_KEY).is_some());
    assert!(rt.presented(SETTINGS_PLUGIN_RELOAD_BTN_KEY).is_some());

    // Write broken JS syntax and click manual reload -> error banner appears without crashing!
    std::fs::write(&dg_entry, "module.exports = {{{ broken").expect("write broken js");
    click_key(&mut rt, SETTINGS_PLUGIN_RELOAD_BTN_KEY, &mut t);

    let deadline = Instant::now() + Duration::from_secs(3);
    while rt
        .state
        .app_state
        .plugin_runtime
        .last_reload_error()
        .is_none()
    {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for non-blocking manual reload error"
        );
        t += 0.05;
        rt.update(|app, _| {
            app.step_tick_for_test(t);
        });
        rt.frame(t);
        std::thread::sleep(Duration::from_millis(10));
    }
    t += 0.05;
    rt.frame(t);
    assert!(rt.presented(SETTINGS_PLUGIN_RELOAD_ERROR_KEY).is_some());
}
